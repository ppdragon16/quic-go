package quic

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	"github.com/daeuniverse/quic-go/internal/flowcontrol"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/wire"
)

type deadlineError struct{}

func (deadlineError) Error() string   { return "deadline exceeded" }
func (deadlineError) Temporary() bool { return true }
func (deadlineError) Timeout() bool   { return true }
func (deadlineError) Unwrap() error   { return os.ErrDeadlineExceeded }

var errDeadline net.Error = &deadlineError{}

// The streamSender is notified by the stream about various events.
type streamSender interface {
	onHasConnectionData()
	onHasStreamData(protocol.StreamID, sendStreamI)
	// updateStreamPriority is called when a stream's scheduling priority
	// changed (RFC 9218), so the framer can re-queue the stream.
	updateStreamPriority(protocol.StreamID)
	onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter)
	// must be called without holding the mutex that is acquired by closeForShutdown
	onStreamCompleted(protocol.StreamID)
}

// Zero-allocation streamSender adapters for the send and receive halves of a
// bidirectional stream. Using pointer-receiver conversions (*bidiSendStreamSender)(s)
// and (*bidiReceiveStreamSender)(s) avoids allocating wrapper structs and closures
// per stream.
type bidiSendStreamSender stream

func (s *bidiSendStreamSender) onHasConnectionData() {
	(*stream)(s).sender.onHasConnectionData()
}
func (s *bidiSendStreamSender) onHasStreamData(id protocol.StreamID, str sendStreamI) {
	(*stream)(s).sender.onHasStreamData(id, str)
}
func (s *bidiSendStreamSender) updateStreamPriority(id protocol.StreamID) {
	(*stream)(s).sender.updateStreamPriority(id)
}
func (s *bidiSendStreamSender) onHasStreamControlFrame(id protocol.StreamID, _ streamControlFrameGetter) {
	st := (*stream)(s)
	st.sender.onHasStreamControlFrame(id, st)
}
func (s *bidiSendStreamSender) onStreamCompleted(protocol.StreamID) {
	st := (*stream)(s)
	st.completedMutex.Lock()
	st.sendStreamCompleted = true
	st.checkIfCompleted()
	st.completedMutex.Unlock()
}

type bidiReceiveStreamSender stream

func (s *bidiReceiveStreamSender) onHasConnectionData() {
	(*stream)(s).sender.onHasConnectionData()
}
func (s *bidiReceiveStreamSender) onHasStreamData(id protocol.StreamID, str sendStreamI) {
	(*stream)(s).sender.onHasStreamData(id, str)
}
func (s *bidiReceiveStreamSender) updateStreamPriority(id protocol.StreamID) {
	(*stream)(s).sender.updateStreamPriority(id)
}
func (s *bidiReceiveStreamSender) onHasStreamControlFrame(id protocol.StreamID, _ streamControlFrameGetter) {
	st := (*stream)(s)
	st.sender.onHasStreamControlFrame(id, st)
}
func (s *bidiReceiveStreamSender) onStreamCompleted(protocol.StreamID) {
	st := (*stream)(s)
	st.completedMutex.Lock()
	st.receiveStreamCompleted = true
	st.checkIfCompleted()
	st.completedMutex.Unlock()
}

var (
	_ streamSender = (*bidiSendStreamSender)(nil)
	_ streamSender = (*bidiReceiveStreamSender)(nil)
)

type streamI interface {
	Stream
	closeForShutdown(error)
	// for receiving
	handleStreamFrame(*wire.StreamFrame, time.Time) error
	handleResetStreamFrame(*wire.ResetStreamFrame, time.Time) error
	// for sending
	hasData() bool
	priority() (urgency int8, incremental bool, generation uint32)
	handleStopSendingFrame(*wire.StopSendingFrame)
	popStreamFrame(protocol.ByteCount, protocol.Version) (_ ackhandler.StreamFrame, _ *wire.StreamDataBlockedFrame, hasMore bool)
	updateSendWindow(protocol.ByteCount)
}

var (
	_ receiveStreamI = (streamI)(nil)
	_ sendStreamI    = (streamI)(nil)
)

// A Stream assembles the data from StreamFrames and provides a super-convenient Read-Interface
//
// Read() and Write() may be called concurrently, but multiple calls to Read() or Write() individually must be synchronized manually.
type stream struct {
	receiveStream
	sendStream

	completedMutex         sync.Mutex
	sender                 streamSender
	receiveStreamCompleted bool
	sendStreamCompleted    bool
}

var (
	_ Stream                   = &stream{}
	_ streamControlFrameGetter = &receiveStream{}
)

// newStream creates a new Stream
func newStream(
	ctx context.Context,
	streamID protocol.StreamID,
	sender streamSender,
	flowController flowcontrol.StreamFlowController,
) *stream {
	s := &stream{}
	initStream(s, ctx, streamID, sender, flowController)
	return s
}

func initStream(
	s *stream,
	ctx context.Context,
	streamID protocol.StreamID,
	sender streamSender,
	flowController flowcontrol.StreamFlowController,
) {
	s.sender = sender
	initSendStream(&s.sendStream, ctx, streamID, (*bidiSendStreamSender)(s), flowController)
	initReceiveStream(&s.receiveStream, streamID, (*bidiReceiveStreamSender)(s), flowController)
}

// need to define StreamID() here, since both receiveStream and readStream have a StreamID()
func (s *stream) StreamID() protocol.StreamID {
	// the result is same for receiveStream and sendStream
	return s.sendStream.StreamID()
}

func (s *stream) Close() error {
	return s.sendStream.Close()
}

func (s *stream) getControlFrame(now time.Time) (_ ackhandler.Frame, ok, hasMore bool) {
	f, ok, _ := s.sendStream.getControlFrame(now)
	if ok {
		return f, true, true
	}
	return s.receiveStream.getControlFrame(now)
}

func (s *stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)  // SetReadDeadline never errors
	_ = s.SetWriteDeadline(t) // SetWriteDeadline never errors
	return nil
}

// CloseForShutdown closes a stream abruptly.
// It makes Read and Write unblock (and return the error) immediately.
// The peer will NOT be informed about this: the stream is closed without sending a FIN or RST.
func (s *stream) closeForShutdown(err error) {
	s.sendStream.closeForShutdown(err)
	s.receiveStream.closeForShutdown(err)
}

// checkIfCompleted is called from the uniStreamSender, when one of the stream halves is completed.
// It makes sure that the onStreamCompleted callback is only called if both receive and send side have completed.
func (s *stream) checkIfCompleted() {
	if s.sendStreamCompleted && s.receiveStreamCompleted {
		s.sender.onStreamCompleted(s.StreamID())
	}
}
