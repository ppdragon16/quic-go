package quic

import (
	"context"
	"errors"
	"fmt"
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

// defaultUrgency is the RFC 9218 urgency used until SetPriority is called.
// RFC 9218 itself defaults incremental to false; we keep the previous
// behaviour (round-robin) to avoid changing scheduling for existing users.
const defaultUrgency = 3

type sendStreamI interface {
	SendStream
	handleStopSendingFrame(*wire.StopSendingFrame)
	hasData() bool
	// priority returns the RFC 9218 urgency, the incremental flag and the
	// generation of the current priority setting. The generation changes
	// whenever the priority is updated, so the framer can discard queue entries
	// that refer to an outdated priority.
	priority() (urgency int8, incremental bool, generation uint32)
	popStreamFrame(protocol.ByteCount, protocol.Version) (_ ackhandler.StreamFrame, _ *wire.StreamDataBlockedFrame, hasMore bool)
	closeForShutdown(error)
	updateSendWindow(protocol.ByteCount)
}

type sendStream struct {
	mutex sync.Mutex

	numOutstandingFrames int64 // outstanding STREAM and RESET_STREAM frames
	retransmissionQueue  []*wire.StreamFrame
	retransHead          int

	parentCtx context.Context
	ctx       context.Context
	ctxCancel context.CancelCauseFunc

	streamID protocol.StreamID
	sender   streamSender

	// RFC 9218 stream priority packed as (generation<<32 | incremental<<3 | urgency)
	// so priority() is lock-free on the hot write/framer path.
	priorityState atomic.Uint64

	writeOffset protocol.ByteCount

	// finalError is the error that is returned by Write.
	// It can either be a cancellation error or the shutdown error.
	finalError             error
	queuedResetStreamFrame *wire.ResetStreamFrame

	finishedWriting bool // set once Close() is called
	finSent         bool // set when a STREAM_FRAME with FIN bit has been sent
	// Set when the application knows about the cancellation.
	// This can happen because the application called CancelWrite,
	// or because Write returned the error (for remote cancellations).
	cancellationFlagged bool
	cancelled           bool // both local and remote cancellations
	closedForShutdown   bool  // set by closeForShutdown
	completed           bool  // set when this stream has been reported to the streamSender as completed
	ctxState            uint8 // 0=live, 1=closed(nil), 2=canceled(finalError)

	dataForWriting []byte // during a Write() call, this slice is the part of p that still needs to be sent out
	nextFrame      *wire.StreamFrame

	writeChan     chan struct{}
	writeMu       sync.Mutex  // protects against concurrent use of Write
	writeWaiting  atomic.Bool // set before blocking on writeChan; signalWrite is a no-op when false
	deadline      time.Time
	deadlineTimer *utils.Timer // lazily allocated, reused across Write calls

	flowController flowcontrol.StreamFlowController
}

var (
	_ SendStream               = &sendStream{}
	_ sendStreamI              = &sendStream{}
	_ streamControlFrameGetter = &sendStream{}
)

func packStreamPriority(urgency int8, incremental bool, generation uint32) uint64 {
	v := uint64(urgency) & 0x7
	if incremental {
		v |= 1 << 3
	}
	return v | (uint64(generation) << 32)
}

func unpackStreamPriority(v uint64) (urgency int8, incremental bool, generation uint32) {
	return int8(v & 0x7), (v & (1 << 3)) != 0, uint32(v >> 32)
}

func newSendStream(
	ctx context.Context,
	streamID protocol.StreamID,
	sender streamSender,
	flowController flowcontrol.StreamFlowController,
) *sendStream {
	s := &sendStream{}
	initSendStream(s, ctx, streamID, sender, flowController)
	return s
}

func initSendStream(
	s *sendStream,
	ctx context.Context,
	streamID protocol.StreamID,
	sender streamSender,
	flowController flowcontrol.StreamFlowController,
) {
	if ctx == nil {
		panic("cannot create context from nil parent")
	}
	s.streamID = streamID
	s.sender = sender
	s.flowController = flowController
	s.priorityState.Store(packStreamPriority(defaultUrgency, true, 0))
	s.parentCtx = ctx
}

func (s *sendStream) StreamID() protocol.StreamID {
	return s.streamID // same for receiveStream and sendStream
}

// SetPriority sets the scheduling priority of the data sent on this stream,
// using the urgency and incremental parameters defined by RFC 9218.
// Urgency is clipped to the range 0 through 7, lower values are sent first.
// Within one urgency level, incremental streams are scheduled round-robin,
// while non-incremental streams are scheduled in stream ID order.
func (s *sendStream) SetPriority(urgency int8, incremental bool) {
	urgency = max(0, min(urgency, 7))
	var changed bool
	for {
		old := s.priorityState.Load()
		oldUrg, oldInc, oldGen := unpackStreamPriority(old)
		if oldUrg == urgency && oldInc == incremental {
			break
		}
		next := packStreamPriority(urgency, incremental, oldGen+1)
		if s.priorityState.CompareAndSwap(old, next) {
			changed = true
			break
		}
	}

	if changed {
		// must be called without holding the mutex
		s.sender.updateStreamPriority(s.streamID)
	}
}

func (s *sendStream) priority() (urgency int8, incremental bool, generation uint32) {
	return unpackStreamPriority(s.priorityState.Load())
}

func (s *sendStream) Write(p []byte) (int, error) {
	// Concurrent use of Write is not permitted (and doesn't make any sense),
	// but sometimes people do it anyway.
	// Make sure that we only execute one call at any given time to avoid hard to debug failures.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	isNewlyCompleted, n, err := s.write(p)
	if isNewlyCompleted {
		s.sender.onStreamCompleted(s.streamID)
	}
	return n, err
}

var errCloseCanceledStream = errors.New("close called for canceled stream")

func (s *sendStream) releaseDeadlineTimerLocked() {
	if s.deadlineTimer != nil {
		utils.PutTimer(s.deadlineTimer)
		s.deadlineTimer = nil
	}
}

func (s *sendStream) write(p []byte) (bool /* is newly completed */, int, error) {
	s.mutex.Lock()

	if s.finalError != nil {
		s.dataForWriting = nil
		if s.cancelled {
			s.cancellationFlagged = true
		}
		completed := s.isNewlyCompleted()
		err := s.finalError
		s.releaseDeadlineTimerLocked()
		s.mutex.Unlock()
		return completed, 0, err
	}
	if s.finishedWriting {
		s.releaseDeadlineTimerLocked()
		s.mutex.Unlock()
		return false, 0, fmt.Errorf("write on closed stream %d", s.streamID)
	}
	if !s.deadline.IsZero() && !time.Now().Before(s.deadline) {
		s.mutex.Unlock()
		return false, 0, errDeadline
	}
	if len(p) == 0 {
		s.mutex.Unlock()
		return false, 0, nil
	}

	s.dataForWriting = p

	var (
		bytesWritten   int
		notifiedSender bool
	)
	for {
		var copied bool
		var deadline time.Time
		// As soon as dataForWriting becomes smaller than a certain size x, we copy all the data to a STREAM frame (s.nextFrame),
		// which can then be popped the next time we assemble a packet.
		// This allows us to return Write() when all data but x bytes have been sent out.
		// When the user now calls Close(), this is much more likely to happen before we popped that last STREAM frame,
		// allowing us to set the FIN bit on that frame (instead of sending an empty STREAM frame with FIN).
		if s.finalError == nil && s.canBufferStreamFrame() && len(s.dataForWriting) > 0 {
			if s.nextFrame == nil {
				f := wire.GetStreamFrame()
				f.Offset = s.writeOffset
				f.StreamID = s.streamID
				f.DataLenPresent = true
				f.Data = quicpool.GetBuffer(len(s.dataForWriting))
				copy(f.Data, s.dataForWriting)
				s.nextFrame = f
			} else {
				prevLen := len(s.nextFrame.Data)
				newLen := prevLen + len(s.dataForWriting)
				if cap(s.nextFrame.Data) >= newLen {
					s.nextFrame.Data = append(s.nextFrame.Data, s.dataForWriting...)
				} else {
					newData := quicpool.GetBuffer(newLen)
					copy(newData, s.nextFrame.Data)
					copy(newData[prevLen:], s.dataForWriting)
					quicpool.PutBuffer(s.nextFrame.Data)
					s.nextFrame.Data = newData
				}
			}
			s.dataForWriting = nil
			bytesWritten = len(p)
			copied = true
		} else {
			bytesWritten = len(p) - len(s.dataForWriting)
			deadline = s.deadline
			if !deadline.IsZero() && !time.Now().Before(deadline) {
				s.dataForWriting = nil
				s.mutex.Unlock()
				return false, bytesWritten, errDeadline
			}
			if s.dataForWriting == nil || s.finalError != nil {
				s.dataForWriting = nil
				break
			}
			if !deadline.IsZero() {
				if s.deadlineTimer == nil {
					s.deadlineTimer = utils.GetTimer()
				}
				s.deadlineTimer.Reset(deadline)
			}
			if s.writeChan == nil {
				s.writeChan = make(chan struct{}, 1)
			}
			s.writeWaiting.Store(true)
		}

		s.mutex.Unlock()
		if !notifiedSender {
			s.sender.onHasStreamData(s.streamID, s) // must be called without holding the mutex
			notifiedSender = true
		}
		if copied {
			return false, bytesWritten, nil
		}
		if deadline.IsZero() {
			<-s.writeChan
		} else {
			select {
			case <-s.writeChan:
				s.deadlineTimer.Stop()
			case <-s.deadlineTimer.Chan():
				s.deadlineTimer.SetRead()
			}
		}
		s.writeWaiting.Store(false)
		s.mutex.Lock()
	}

	if bytesWritten == len(p) {
		s.mutex.Unlock()
		return false, bytesWritten, nil
	}
	if s.finalError != nil {
		s.dataForWriting = nil
		if s.cancelled {
			s.cancellationFlagged = true
		}
		completed := s.isNewlyCompleted()
		err := s.finalError
		s.releaseDeadlineTimerLocked()
		s.mutex.Unlock()
		return completed, bytesWritten, err
	}
	s.mutex.Unlock()
	return false, bytesWritten, nil
}

func (s *sendStream) canBufferStreamFrame() bool {
	var l protocol.ByteCount
	if s.nextFrame != nil {
		l = s.nextFrame.DataLen()
	}
	return l+protocol.ByteCount(len(s.dataForWriting)) <= protocol.MaxPacketBufferSize
}

// popStreamFrame returns the next STREAM frame that is supposed to be sent on this stream
// maxBytes is the maximum length this frame (including frame header) will have.
func (s *sendStream) popStreamFrame(maxBytes protocol.ByteCount, v protocol.Version) (_ ackhandler.StreamFrame, _ *wire.StreamDataBlockedFrame, hasMore bool) {
	s.mutex.Lock()
	f, blocked, hasMoreData := s.popNewOrRetransmittedStreamFrame(maxBytes, v)
	if f != nil {
		s.numOutstandingFrames++
	}
	s.mutex.Unlock()

	if f == nil {
		return ackhandler.StreamFrame{}, blocked, hasMoreData
	}
	return ackhandler.StreamFrame{
		Frame:   f,
		Handler: (*sendStreamAckHandler)(s),
	}, blocked, hasMoreData
}

func (s *sendStream) popNewOrRetransmittedStreamFrame(maxBytes protocol.ByteCount, v protocol.Version) (_ *wire.StreamFrame, _ *wire.StreamDataBlockedFrame, hasMoreData bool) {
	if s.finalError != nil {
		return nil, nil, false
	}

	if s.retransHead < len(s.retransmissionQueue) {
		f, hasMoreRetransmissions := s.maybeGetRetransmission(maxBytes, v)
		if f != nil || hasMoreRetransmissions {
			if f == nil {
				return nil, nil, true
			}
			// We always claim that we have more data to send.
			// This might be incorrect, in which case there'll be a spurious call to popStreamFrame in the future.
			return f, nil, true
		}
	}

	if len(s.dataForWriting) == 0 && s.nextFrame == nil {
		if s.finishedWriting && !s.finSent {
			s.finSent = true
			// FIN-only frame: take it from the stream frame pool like every
			// other send-side STREAM frame. A fresh literal here was the only
			// production path bypassing the pool — one heap allocation per
			// stream close — yet it is handed back via PutBack on ack anyway,
			// so it also entered the pool without ever having been taken from
			// it.
			f := wire.GetStreamFrame()
			f.StreamID = s.streamID
			f.Offset = s.writeOffset
			f.DataLenPresent = true
			f.Fin = true
			return f, nil, false
		}
		return nil, nil, false
	}

	sendWindow := s.flowController.SendWindowSize()
	if sendWindow == 0 {
		return nil, nil, true
	}

	f, hasMoreData := s.popNewStreamFrame(maxBytes, sendWindow, v)
	if f == nil {
		return nil, nil, hasMoreData
	}
	if f.DataLen() > 0 {
		s.writeOffset += f.DataLen()
		s.flowController.AddBytesSent(f.DataLen())
	}
	var blocked *wire.StreamDataBlockedFrame
	// If the entire send window is used, the stream might have become blocked on stream-level flow control.
	// This is not guaranteed though, because the stream might also have been blocked on connection-level flow control.
	if f.DataLen() == sendWindow && s.flowController.IsNewlyBlocked() {
		blocked = &wire.StreamDataBlockedFrame{StreamID: s.streamID, MaximumStreamData: s.writeOffset}
	}
	f.Fin = s.finishedWriting && s.dataForWriting == nil && s.nextFrame == nil && !s.finSent
	if f.Fin {
		s.finSent = true
	}
	return f, blocked, hasMoreData
}

func (s *sendStream) popNewStreamFrame(maxBytes, sendWindow protocol.ByteCount, v protocol.Version) (*wire.StreamFrame, bool) {
	if s.nextFrame != nil {
		maxDataLen := min(sendWindow, s.nextFrame.MaxDataLen(maxBytes, v))
		if maxDataLen == 0 {
			return nil, true
		}
		nextFrame := s.nextFrame
		s.nextFrame = nil
		dataLen := nextFrame.DataLen()
		if dataLen > maxDataLen {
			s.nextFrame = wire.GetStreamFrame()
			s.nextFrame.StreamID = s.streamID
			s.nextFrame.Offset = s.writeOffset + maxDataLen
			s.nextFrame.DataLenPresent = true
			rem := dataLen - maxDataLen
			s.nextFrame.Data = quicpool.GetBuffer(int(rem))
			copy(s.nextFrame.Data, nextFrame.Data[maxDataLen:dataLen])
			// Prefix slice: cap preserved for PutBuffer size-class matching.
			nextFrame.Data = nextFrame.Data[:maxDataLen]
		} else {
			if dataLen < maxDataLen && len(s.dataForWriting) > 0 {
				extra := min(maxDataLen-dataLen, protocol.ByteCount(len(s.dataForWriting)))
				newLen := int(dataLen + extra)
				if cap(nextFrame.Data) >= newLen {
					nextFrame.Data = nextFrame.Data[:newLen]
					copy(nextFrame.Data[int(dataLen):], s.dataForWriting[:int(extra)])
				} else {
					buf := quicpool.GetBuffer(newLen)
					copy(buf, nextFrame.Data)
					copy(buf[int(dataLen):], s.dataForWriting[:int(extra)])
					if nextFrame.Data != nil {
						quicpool.PutBuffer(nextFrame.Data)
					}
					nextFrame.Data = buf
				}
				if extra == protocol.ByteCount(len(s.dataForWriting)) {
					s.dataForWriting = nil
				} else {
					s.dataForWriting = s.dataForWriting[extra:]
				}
			}
			if s.dataForWriting == nil || s.canBufferStreamFrame() {
				s.signalWrite()
			}
		}
		return nextFrame, s.nextFrame != nil || s.dataForWriting != nil
	}

	f := wire.GetStreamFrame()
	f.Fin = false
	f.StreamID = s.streamID
	f.Offset = s.writeOffset
	f.DataLenPresent = true
	// Data is nil from GetStreamFrame; allocated in getDataForWriting.

	hasMoreData := s.popNewStreamFrameWithoutBuffer(f, maxBytes, sendWindow, v)
	if len(f.Data) == 0 && !f.Fin {
		f.PutBack()
		return nil, hasMoreData
	}
	return f, hasMoreData
}

func (s *sendStream) popNewStreamFrameWithoutBuffer(f *wire.StreamFrame, maxBytes, sendWindow protocol.ByteCount, v protocol.Version) bool {
	maxDataLen := f.MaxDataLen(maxBytes, v)
	if maxDataLen == 0 { // a STREAM frame must have at least one byte of data
		return s.dataForWriting != nil || s.nextFrame != nil || s.finishedWriting
	}
	s.getDataForWriting(f, min(maxDataLen, sendWindow))

	return s.dataForWriting != nil || s.nextFrame != nil || s.finishedWriting
}

func (s *sendStream) maybeGetRetransmission(maxBytes protocol.ByteCount, v protocol.Version) (*wire.StreamFrame, bool /* has more retransmissions */) {
	f := s.retransmissionQueue[s.retransHead]
	newFrame, needsSplit := f.MaybeSplitOffFrame(maxBytes, v)
	if needsSplit {
		return newFrame, true
	}
	s.retransmissionQueue[s.retransHead] = nil
	s.retransHead++
	if s.retransHead == len(s.retransmissionQueue) {
		s.retransmissionQueue = s.retransmissionQueue[:0]
		s.retransHead = 0
		return f, false
	}
	return f, true
}

func (s *sendStream) hasData() bool {
	s.mutex.Lock()
	hasData := len(s.dataForWriting) > 0
	s.mutex.Unlock()
	return hasData
}

func (s *sendStream) getDataForWriting(f *wire.StreamFrame, maxBytes protocol.ByteCount) {
	n := min(protocol.ByteCount(len(s.dataForWriting)), maxBytes)
	f.Data = quicpool.GetBuffer(int(n))
	copy(f.Data, s.dataForWriting[:n])
	if protocol.ByteCount(len(s.dataForWriting)) <= maxBytes {
		s.dataForWriting = nil
		s.signalWrite()
	} else {
		s.dataForWriting = s.dataForWriting[n:]
		if s.canBufferStreamFrame() {
			s.signalWrite()
		}
	}
}

func (s *sendStream) isNewlyCompleted() bool {
	if s.completed {
		return false
	}
	// We need to keep the stream around until all frames have been sent and acknowledged.
	if s.numOutstandingFrames > 0 || s.retransHead < len(s.retransmissionQueue) || s.queuedResetStreamFrame != nil {
		return false
	}
	// The stream is completed if we sent the FIN.
	if s.finSent {
		s.completed = true
		return true
	}
	// The stream is also completed if:
	// 1. the application called CancelWrite, or
	// 2. we received a STOP_SENDING, and
	// 		* the application consumed the error via Write, or
	//		* the application called Close
	if s.cancelled && (s.cancellationFlagged || s.finishedWriting) {
		s.completed = true
		return true
	}
	return false
}

func (s *sendStream) Close() error {
	s.mutex.Lock()
	if s.closedForShutdown || s.finishedWriting {
		s.mutex.Unlock()
		return nil
	}
	s.finishedWriting = true
	cancelled := s.cancelled
	if cancelled {
		s.cancellationFlagged = true
	}
	completed := s.isNewlyCompleted()
	var ctxCancel context.CancelCauseFunc
	if !cancelled {
		if s.ctx != nil {
			ctxCancel = s.ctxCancel
		} else if s.ctxState == 0 {
			if s.parentCtx.Err() != nil {
				s.ctx = s.parentCtx
			} else {
				s.ctxState = 1
			}
		}
	}
	s.mutex.Unlock()

	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	if cancelled {
		return errCloseCanceledStream
	}
	s.sender.onHasStreamData(s.streamID, s) // need to send the FIN, must be called without holding the mutex

	if ctxCancel != nil {
		ctxCancel(nil)
	}
	return nil
}

func (s *sendStream) CancelWrite(errorCode StreamErrorCode) {
	s.cancelWrite(errorCode, false)
}

// cancelWrite cancels the stream
// It is possible to cancel a stream after it has been closed, both locally and remotely.
// This is useful to prevent the retransmission of outstanding stream data.
func (s *sendStream) cancelWrite(errorCode qerr.StreamErrorCode, remote bool) {
	s.mutex.Lock()
	if s.closedForShutdown || s.completed {
		s.mutex.Unlock()
		return
	}
	if !remote {
		s.cancellationFlagged = true
		if s.cancelled {
			completed := s.isNewlyCompleted()
			s.mutex.Unlock()
			// The user has called CancelWrite. If the previous cancellation was
			// because of a STOP_SENDING, we don't need to flag the error to the
			// user anymore.
			if completed {
				s.sender.onStreamCompleted(s.streamID)
			}
			return
		}
	}
	if s.cancelled {
		s.mutex.Unlock()
		return
	}
	s.cancelled = true
	s.finalError = &StreamError{StreamID: s.streamID, ErrorCode: errorCode, Remote: remote}
	var ctxCancel context.CancelCauseFunc
	finalErr := s.finalError
	if s.ctx != nil {
		ctxCancel = s.ctxCancel
	} else if s.ctxState == 0 {
		if s.parentCtx.Err() != nil {
			s.ctx = s.parentCtx
		} else {
			s.ctxState = 2
		}
	}
	// This stream will not retransmit anything: return the buffers it owns.
	// In-flight frames are released when the peer acknowledges them, when they
	// are declared lost, or (on connection shutdown) by ReleaseStreamFrames.
	s.numOutstandingFrames = 0
	s.releaseOwnedBuffers()
	s.queuedResetStreamFrame = &wire.ResetStreamFrame{
		StreamID:  s.streamID,
		FinalSize: s.writeOffset,
		ErrorCode: errorCode,
	}
	s.mutex.Unlock()

	if ctxCancel != nil {
		ctxCancel(finalErr)
	}
	s.signalWrite()
	s.sender.onHasStreamControlFrame(s.streamID, s)
}

func (s *sendStream) updateSendWindow(limit protocol.ByteCount) {
	updated := s.flowController.UpdateSendWindow(limit)
	if !updated { // duplicate or reordered MAX_STREAM_DATA frame
		return
	}
	s.mutex.Lock()
	hasStreamData := s.finalError == nil && (s.dataForWriting != nil || s.nextFrame != nil)
	s.mutex.Unlock()
	if hasStreamData {
		s.sender.onHasStreamData(s.streamID, s)
	}
}

func (s *sendStream) handleStopSendingFrame(frame *wire.StopSendingFrame) {
	s.cancelWrite(frame.ErrorCode, true)
}

func (s *sendStream) getControlFrame(time.Time) (_ ackhandler.Frame, ok, hasMore bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.queuedResetStreamFrame == nil {
		return ackhandler.Frame{}, false, false
	}
	s.numOutstandingFrames++
	f := ackhandler.Frame{
		Frame:   s.queuedResetStreamFrame,
		Handler: (*sendStreamResetStreamHandler)(s),
	}
	s.queuedResetStreamFrame = nil
	return f, true, false
}

func (s *sendStream) Context() context.Context {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.ctx == nil {
		switch s.ctxState {
		case 0:
			s.ctx, s.ctxCancel = context.WithCancelCause(s.parentCtx)
		case 1:
			s.ctx, s.ctxCancel = context.WithCancelCause(context.WithoutCancel(s.parentCtx))
			s.ctxCancel(nil)
		case 2:
			s.ctx, s.ctxCancel = context.WithCancelCause(context.WithoutCancel(s.parentCtx))
			s.ctxCancel(s.finalError)
		}
	}
	return s.ctx
}

func (s *sendStream) SetWriteDeadline(t time.Time) error {
	s.mutex.Lock()
	s.deadline = t
	s.mutex.Unlock()
	s.signalWrite()
	return nil
}

// CloseForShutdown closes a stream abruptly.
// It makes Write unblock (and return the error) immediately.
// The peer will NOT be informed about this: the stream is closed without sending a FIN or RST.
func (s *sendStream) closeForShutdown(err error) {
	s.mutex.Lock()
	if s.closedForShutdown {
		s.mutex.Unlock()
		return
	}
	s.closedForShutdown = true
	s.queuedResetStreamFrame = nil
	s.releaseOwnedBuffers()
	if s.finalError == nil && !s.finishedWriting {
		s.finalError = err
	}
	s.mutex.Unlock()
	s.signalWrite()
}

// releaseOwnedBuffers returns the pooled buffers this stream still owns: the
// unsent split remainder in nextFrame and every frame in the retransmission
// queue. Frames that are in flight are owned by the sent-packet history and
// come back through OnAcked/OnLost (or, when the whole connection shuts down,
// through the sentPacketHandler's ReleaseStreamFrames). Without this, a
// cancelled or shut-down stream drops class-sized buffers to the GC, showing
// up as an ever-growing gets/puts deficit in the shared pool. Callers must
// hold s.mutex.
func (s *sendStream) releaseOwnedBuffers() {
	if s.nextFrame != nil {
		s.nextFrame.PutBack()
		s.nextFrame = nil
	}
	for i := s.retransHead; i < len(s.retransmissionQueue); i++ {
		s.retransmissionQueue[i].PutBack()
		s.retransmissionQueue[i] = nil
	}
	s.retransmissionQueue = nil
	s.retransHead = 0
}

// signalWrite performs a non-blocking send on the writeChan.
// It only touches the channel if a writer is actually blocked (writeWaiting set),
// avoiding per-frame channel lock/unlock in the hot path.
func (s *sendStream) signalWrite() {
	if !s.writeWaiting.Load() {
		return
	}
	select {
	case s.writeChan <- struct{}{}:
	default:
	}
}

type sendStreamAckHandler sendStream

var (
	_ ackhandler.FrameHandler               = &sendStreamAckHandler{}
	_ ackhandler.StreamFrameBatchAckHandler = &sendStreamAckHandler{}
)

func (s *sendStreamAckHandler) OnAcked(f wire.Frame) {
	sf := f.(*wire.StreamFrame)
	sf.PutBack()
	s.OnAckedBatch(1)
}

func (s *sendStreamAckHandler) OnAckedBatch(count int) {
	s.mutex.Lock()
	if s.cancelled {
		s.mutex.Unlock()
		return
	}
	s.numOutstandingFrames -= int64(count)
	if s.numOutstandingFrames < 0 {
		panic("numOutStandingFrames negative")
	}
	completed := (*sendStream)(s).isNewlyCompleted()
	s.mutex.Unlock()

	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
}

func (s *sendStreamAckHandler) OnLost(f wire.Frame) {
	sf := f.(*wire.StreamFrame)
	s.mutex.Lock()
	if s.cancelled {
		s.mutex.Unlock()
		// The cancelled stream dropped its retransmission queue already and
		// will not resend this frame, so the buffer goes back now instead of
		// leaking with the frame.
		sf.PutBack()
		return
	}
	sf.DataLenPresent = true
	if s.retransHead > 0 && len(s.retransmissionQueue) == cap(s.retransmissionQueue) && s.retransHead >= len(s.retransmissionQueue)/2 {
		n := copy(s.retransmissionQueue, s.retransmissionQueue[s.retransHead:])
		clear(s.retransmissionQueue[n:])
		s.retransmissionQueue = s.retransmissionQueue[:n]
		s.retransHead = 0
	}
	s.retransmissionQueue = append(s.retransmissionQueue, sf)
	s.numOutstandingFrames--
	if s.numOutstandingFrames < 0 {
		panic("numOutStandingFrames negative")
	}
	s.mutex.Unlock()

	s.sender.onHasStreamData(s.streamID, (*sendStream)(s))
}

type sendStreamResetStreamHandler sendStream

var _ ackhandler.FrameHandler = &sendStreamResetStreamHandler{}

func (s *sendStreamResetStreamHandler) OnAcked(wire.Frame) {
	s.mutex.Lock()
	s.numOutstandingFrames--
	if s.numOutstandingFrames < 0 {
		panic("numOutStandingFrames negative")
	}
	completed := (*sendStream)(s).isNewlyCompleted()
	s.mutex.Unlock()

	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
}

func (s *sendStreamResetStreamHandler) OnLost(f wire.Frame) {
	s.mutex.Lock()
	s.queuedResetStreamFrame = f.(*wire.ResetStreamFrame)
	s.numOutstandingFrames--
	s.mutex.Unlock()
	s.sender.onHasStreamControlFrame(s.streamID, (*sendStream)(s))
}
