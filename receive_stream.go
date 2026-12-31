package quic

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	"github.com/daeuniverse/quic-go/internal/flowcontrol"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/qerr"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
	quicpool "github.com/daeuniverse/quic-go/pool"
)

type receiveStreamI interface {
	ReceiveStream

	handleStreamFrame(*wire.StreamFrame, time.Time) error
	handleResetStreamFrame(*wire.ResetStreamFrame, time.Time) error
	closeForShutdown(error)
}

type receiveStream struct {
	mutex sync.Mutex

	streamID protocol.StreamID

	sender streamSender

	frameQueue  frameSorter2
	finalOffset protocol.ByteCount

	currentFrame       []byte
	currentFrameBuf    []byte // nil for crypto streams; non-nil → return to quicpool when done
	readPosInFrame     int
	currentFrameIsLast bool // is the currentFrame the last frame on this stream

	queuedStopSending   bool
	queuedMaxStreamData bool

	// Set once we read the io.EOF or the cancellation error.
	// Note that for local cancellations, this doesn't necessarily mean that we know the final offset yet.
	errorRead           bool
	completed           bool // set once we've called streamSender.onStreamCompleted
	cancelledRemotely   bool
	cancelledLocally    bool
	cancelErr           *StreamError
	closeForShutdownErr error

	readChan      chan struct{}
	readMu        sync.Mutex  // protects against concurrent use of Read
	readWaiting   atomic.Bool // set before blocking on readChan; signalRead is a no-op when false
	deadline      time.Time
	deadlineTimer *utils.Timer // lazily allocated, reused across Read calls

	flowController flowcontrol.StreamFlowController
}

var (
	_ ReceiveStream            = &receiveStream{}
	_ receiveStreamI           = &receiveStream{}
	_ streamControlFrameGetter = &receiveStream{}
)

func newReceiveStream(
	streamID protocol.StreamID,
	sender streamSender,
	flowController flowcontrol.StreamFlowController,
) *receiveStream {
	s := &receiveStream{}
	initReceiveStream(s, streamID, sender, flowController)
	return s
}

func initReceiveStream(
	s *receiveStream,
	streamID protocol.StreamID,
	sender streamSender,
	flowController flowcontrol.StreamFlowController,
) {
	s.streamID = streamID
	s.sender = sender
	s.flowController = flowController
	s.frameQueue = frameSorter2{gapCount: 1}
	s.finalOffset = protocol.MaxByteCount
}

func (s *receiveStream) StreamID() protocol.StreamID {
	return s.streamID
}

// Read implements io.Reader. It is not thread safe!
func (s *receiveStream) Read(p []byte) (int, error) {
	// Concurrent use of Read is not permitted (and doesn't make any sense),
	// but sometimes people do it anyway.
	// Make sure that we only execute one call at any given time to avoid hard to debug failures.
	s.readMu.Lock()
	defer s.readMu.Unlock()

	s.mutex.Lock()
	queuedStreamWindowUpdate, queuedConnWindowUpdate, n, err := s.readImpl(p)
	completed := s.isNewlyCompleted()
	s.mutex.Unlock()

	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	if queuedStreamWindowUpdate {
		s.sender.onHasStreamControlFrame(s.streamID, s)
	}
	if queuedConnWindowUpdate {
		s.sender.onHasConnectionData()
	}
	return n, err
}

// ReadByte implements io.ByteReader so varint readers (e.g. HTTP/3 frame
// parsers) can read stream bytes directly without allocating a wrapper or
// taking the multi-frame copy loop on the common in-frame fast path.
func (s *receiveStream) ReadByte() (byte, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	s.mutex.Lock()
	var b byte
	var err error
	var queuedStreamWindowUpdate, queuedConnWindowUpdate, completed bool
	if s.deadline.IsZero() && !s.cancelledRemotely && !s.cancelledLocally && s.closeForShutdownErr == nil &&
		s.currentFrame != nil && s.readPosInFrame < len(s.currentFrame) &&
		(s.readPosInFrame+1 < len(s.currentFrame) || !s.currentFrameIsLast) {
		b = s.currentFrame[s.readPosInFrame]
		s.readPosInFrame++
		queuedStreamWindowUpdate, queuedConnWindowUpdate = s.flowController.AddBytesRead(1)
		if queuedStreamWindowUpdate {
			s.queuedMaxStreamData = true
		}
	} else {
		var buf [1]byte
		var n int
		queuedStreamWindowUpdate, queuedConnWindowUpdate, n, err = s.readImpl(buf[:])
		if n > 0 {
			b = buf[0]
			// Per io.ByteReader contract, if ReadByte returns an error no byte
			// was consumed (callers like quicvarint.Read discard b on err != nil).
			// Defer io.EOF and stream completion until the next Read/ReadByte.
			if err == io.EOF {
				err = nil
				s.errorRead = false
			}
		}
		completed = s.isNewlyCompleted()
	}
	s.mutex.Unlock()

	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	if queuedStreamWindowUpdate {
		s.sender.onHasStreamControlFrame(s.streamID, s)
	}
	if queuedConnWindowUpdate {
		s.sender.onHasConnectionData()
	}
	return b, err
}

func (s *receiveStream) isNewlyCompleted() bool {
	if s.completed {
		return false
	}
	// We need to know the final offset (either via FIN or RESET_STREAM) for flow control accounting.
	if s.finalOffset == protocol.MaxByteCount {
		return false
	}
	// We're done with the stream if it was cancelled locally...
	if s.cancelledLocally {
		s.completed = true
		return true
	}
	// ... or if the error (either io.EOF or the reset error) was read
	if s.errorRead {
		s.completed = true
		return true
	}
	return false
}

func (s *receiveStream) releaseDeadlineTimerLocked() {
	if s.deadlineTimer != nil {
		utils.PutTimer(s.deadlineTimer)
		s.deadlineTimer = nil
	}
}

func (s *receiveStream) readImpl(p []byte) (hasStreamWindowUpdate bool, hasConnWindowUpdate bool, _ int, _ error) {
	if s.currentFrameIsLast && s.currentFrame == nil {
		s.errorRead = true
		s.releaseDeadlineTimerLocked()
		return false, false, 0, io.EOF
	}
	if s.cancelledRemotely || s.cancelledLocally {
		s.errorRead = true
		s.releaseDeadlineTimerLocked()
		return false, false, 0, s.cancelErr
	}
	if s.closeForShutdownErr != nil {
		s.releaseDeadlineTimerLocked()
		return false, false, 0, s.closeForShutdownErr
	}

	var bytesRead int
	var retErr error
	for bytesRead < len(p) {
		if s.currentFrame == nil || s.readPosInFrame >= len(s.currentFrame) {
			s.dequeueNextFrame()
		}
		if s.currentFrame == nil && bytesRead > 0 {
			retErr = s.closeForShutdownErr
			break
		}

		for {
			// Stop waiting on errors
			if s.closeForShutdownErr != nil {
				retErr = s.closeForShutdownErr
				goto done
			}
			if s.cancelledRemotely || s.cancelledLocally {
				s.errorRead = true
				s.releaseDeadlineTimerLocked()
				return false, false, 0, s.cancelErr
			}

			deadline := s.deadline
			if !deadline.IsZero() && !time.Now().Before(deadline) {
				retErr = errDeadline
				goto done
			}

			if s.currentFrame != nil || s.currentFrameIsLast {
				break
			}

			if !deadline.IsZero() {
				if s.deadlineTimer == nil {
					s.deadlineTimer = utils.GetTimer()
				}
				s.deadlineTimer.Reset(deadline)
			}

			if s.readChan == nil {
				s.readChan = make(chan struct{}, 1)
			}
			s.readWaiting.Store(true)
			s.mutex.Unlock()
			if deadline.IsZero() {
				<-s.readChan
			} else {
				select {
				case <-s.readChan:
					s.deadlineTimer.Stop()
				case <-s.deadlineTimer.Chan():
					s.deadlineTimer.SetRead()
				}
			}
			s.readWaiting.Store(false)
			s.mutex.Lock()
			if s.currentFrame == nil {
				s.dequeueNextFrame()
			}
		}

		if bytesRead > len(p) {
			retErr = fmt.Errorf("BUG: bytesRead (%d) > len(p) (%d) in stream.Read", bytesRead, len(p))
			break
		}
		if s.readPosInFrame > len(s.currentFrame) {
			retErr = fmt.Errorf("BUG: readPosInFrame (%d) > frame.DataLen (%d) in stream.Read", s.readPosInFrame, len(s.currentFrame))
			break
		}

		m := copy(p[bytesRead:], s.currentFrame[s.readPosInFrame:])
		s.readPosInFrame += m
		bytesRead += m

		if s.readPosInFrame >= len(s.currentFrame) && s.currentFrameIsLast {
			s.releaseBufferedFrames()
			s.errorRead = true
			retErr = io.EOF
			break
		}
	}

done:
	if s.errorRead || s.cancelledRemotely || s.cancelledLocally || s.closeForShutdownErr != nil {
		s.releaseDeadlineTimerLocked()
	}
	// Hoist flow-control accounting out of the per-frame loop so a multi-frame
	// Read updates stream + connection flow controllers once instead of once
	// per frame. When a RESET_STREAM was received, the flow controller was
	// already informed about the final byteOffset for this stream.
	if bytesRead > 0 && !s.cancelledRemotely {
		hasStream, hasConn := s.flowController.AddBytesRead(protocol.ByteCount(bytesRead))
		if hasStream {
			s.queuedMaxStreamData = true
			hasStreamWindowUpdate = true
		}
		if hasConn {
			hasConnWindowUpdate = true
		}
	}
	return hasStreamWindowUpdate, hasConnWindowUpdate, bytesRead, retErr
}

func (s *receiveStream) dequeueNextFrame() {
	var offset protocol.ByteCount
	// We're done with the last frame. Release the buffer.
	if s.currentFrameBuf != nil {
		quicpool.PutBuffer(s.currentFrameBuf)
	}
	offset, s.currentFrame, s.currentFrameBuf = s.frameQueue.Pop()
	s.currentFrameIsLast = offset+protocol.ByteCount(len(s.currentFrame)) >= s.finalOffset
	s.readPosInFrame = 0
}

func (s *receiveStream) abandonFlowControl() bool {
	if fc, ok := s.flowController.(interface{ AbandonAndCheckConn() bool }); ok {
		return fc.AbandonAndCheckConn()
	}
	s.flowController.Abandon()
	return false
}

func (s *receiveStream) CancelRead(errorCode StreamErrorCode) {
	s.mutex.Lock()
	queuedNewControlFrame := s.cancelReadImpl(errorCode)
	completed := s.isNewlyCompleted()
	s.mutex.Unlock()

	var hasConnWindowUpdate bool
	if completed {
		hasConnWindowUpdate = s.abandonFlowControl()
	}
	if queuedNewControlFrame {
		s.sender.onHasStreamControlFrame(s.streamID, s)
	}
	if hasConnWindowUpdate {
		s.sender.onHasConnectionData()
	}
	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
}

func (s *receiveStream) cancelReadImpl(errorCode qerr.StreamErrorCode) (queuedNewControlFrame bool) {
	if s.cancelledLocally { // duplicate call to CancelRead
		return false
	}
	if s.closeForShutdownErr != nil {
		return false
	}
	s.cancelledLocally = true
	s.queuedMaxStreamData = false
	s.releaseBufferedFrames()
	if s.errorRead || s.cancelledRemotely {
		return false
	}
	s.queuedStopSending = true
	s.cancelErr = &StreamError{StreamID: s.streamID, ErrorCode: errorCode, Remote: false}
	s.signalRead()
	return true
}

func (s *receiveStream) handleStreamFrame(frame *wire.StreamFrame, now time.Time) error {
	s.mutex.Lock()
	err := s.handleStreamFrameImpl(frame, now)
	completed := s.isNewlyCompleted()
	s.mutex.Unlock()

	if completed {
		if s.abandonFlowControl() {
			s.sender.onHasConnectionData()
		}
		s.sender.onStreamCompleted(s.streamID)
	}
	return err
}

func (s *receiveStream) handleStreamFrameImpl(frame *wire.StreamFrame, now time.Time) error {
	if s.closeForShutdownErr != nil {
		return nil
	}
	maxOffset := frame.Offset + frame.DataLen()
	if err := s.flowController.UpdateHighestReceived(maxOffset, frame.Fin, now); err != nil {
		return err
	}
	if frame.Fin {
		s.finalOffset = maxOffset
	}
	if s.cancelledLocally || s.cancelledRemotely || s.errorRead {
		return nil
	}
	if len(frame.Data) > 0 && maxOffset > s.frameQueue.readPos {
		buf := quicpool.GetBuffer(len(frame.Data))
		copy(buf, frame.Data)
		if err := s.frameQueue.Push(buf, frame.Offset, buf); err != nil {
			return err
		}
	}
	s.signalRead()
	return nil
}

func (s *receiveStream) handleResetStreamFrame(frame *wire.ResetStreamFrame, now time.Time) error {
	s.mutex.Lock()
	hasConnWindowUpdate, err := s.handleResetStreamFrameImpl(frame, now)
	s.releaseBufferedFrames()
	completed := s.isNewlyCompleted()
	s.mutex.Unlock()

	if hasConnWindowUpdate {
		s.sender.onHasConnectionData()
	}
	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	return err
}

func (s *receiveStream) handleResetStreamFrameImpl(frame *wire.ResetStreamFrame, now time.Time) (bool, error) {
	if s.closeForShutdownErr != nil {
		return false, nil
	}
	if err := s.flowController.UpdateHighestReceived(frame.FinalSize, true, now); err != nil {
		return false, err
	}
	s.finalOffset = frame.FinalSize

	// ignore duplicate RESET_STREAM frames for this stream (after checking their final offset)
	if s.cancelledRemotely {
		return false, nil
	}
	hasConnWindowUpdate := s.abandonFlowControl()
	// don't save the error if the RESET_STREAM frames was received after CancelRead was called
	if s.cancelledLocally {
		return hasConnWindowUpdate, nil
	}
	s.cancelledRemotely = true
	s.cancelErr = &StreamError{StreamID: s.streamID, ErrorCode: frame.ErrorCode, Remote: true}
	s.signalRead()
	return hasConnWindowUpdate, nil
}

func (s *receiveStream) getControlFrame(now time.Time) (_ ackhandler.Frame, ok, hasMore bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if !s.queuedStopSending && !s.queuedMaxStreamData {
		return ackhandler.Frame{}, false, false
	}
	if s.queuedStopSending {
		s.queuedStopSending = false
		return ackhandler.Frame{
			Frame: &wire.StopSendingFrame{StreamID: s.streamID, ErrorCode: s.cancelErr.ErrorCode},
		}, true, s.queuedMaxStreamData
	}

	s.queuedMaxStreamData = false
	offset := s.flowController.GetWindowUpdate(now)
	if offset == 0 {
		return ackhandler.Frame{}, false, false
	}
	msd := wire.GetMaxStreamDataFrame()
	msd.StreamID = s.streamID
	msd.MaximumStreamData = offset
	return ackhandler.Frame{
		Frame: msd,
	}, true, false
}

func (s *receiveStream) SetReadDeadline(t time.Time) error {
	s.mutex.Lock()
	s.deadline = t
	s.mutex.Unlock()
	s.signalRead()
	return nil
}

// releaseBufferedFrames returns every pooled buffer still held by this stream
// to the pool: the frame currently being read plus all frames buffered in the
// frame sorter. Callers must hold s.mutex.
func (s *receiveStream) releaseBufferedFrames() {
	// Drop the slice reference before returning the backing buffer to the
	// pool, so no stale header can alias a buffer that has been put back.
	s.currentFrame = nil
	if s.currentFrameBuf != nil {
		quicpool.PutBuffer(s.currentFrameBuf)
		s.currentFrameBuf = nil
	}
	s.frameQueue.Release()
}

// CloseForShutdown closes a stream abruptly.
// It makes Read unblock (and return the error) immediately.
// The peer will NOT be informed about this: the stream is closed without sending a FIN or RESET.
func (s *receiveStream) closeForShutdown(err error) {
	s.mutex.Lock()
	s.closeForShutdownErr = err
	s.queuedStopSending = false
	s.queuedMaxStreamData = false
	s.releaseBufferedFrames()
	s.mutex.Unlock()
	s.signalRead()
}

// signalRead performs a non-blocking send on the readChan.
// It only touches the channel if the reader is actually blocked (readWaiting set),
// avoiding per-packet channel lock/unlock in the hot path.
func (s *receiveStream) signalRead() {
	if !s.readWaiting.Load() {
		return
	}
	select {
	case s.readChan <- struct{}{}:
	default:
	}
}
