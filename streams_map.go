package quic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/quic-go/internal/flowcontrol"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/qerr"
	"github.com/daeuniverse/quic-go/internal/wire"
)

type streamError struct {
	message string
	nums    []protocol.StreamNum
	errCode qerr.TransportErrorCode
}

func (e streamError) Error() string {
	return e.message
}

type formattedStreamError struct {
	message string
	errCode qerr.TransportErrorCode
}

func (e formattedStreamError) Error() string { return e.message }

func convertStreamError(err error, stype protocol.StreamType, pers protocol.Perspective) error {
	strError, ok := err.(streamError)
	if !ok {
		return err
	}
	ids := make([]interface{}, len(strError.nums))
	for i, num := range strError.nums {
		ids[i] = num.StreamID(stype, pers)
	}
	msg := fmt.Sprintf(strError.Error(), ids...)
	if strError.errCode != 0 {
		return formattedStreamError{message: msg, errCode: strError.errCode}
	}
	return errors.New(msg)
}

type streamOpenErr struct{ error }

var _ net.Error = &streamOpenErr{}

func (streamOpenErr) Timeout() bool   { return false }
func (e streamOpenErr) Unwrap() error { return e.error }

func (e streamOpenErr) Temporary() bool {
	// In older versions of quic-go, the stream limit error was documented to be a net.Error.Temporary.
	// This function was since deprecated, but we keep the existing behavior.
	return errors.Is(e, &StreamLimitReachedError{})
}

// StreamLimitReachedError is returned from Connection.OpenStream and Connection.OpenUniStream
// when it is not possible to open a new stream because the number of opens streams reached
// the peer's stream limit.
type StreamLimitReachedError struct{}

func (e StreamLimitReachedError) Error() string { return "too many open streams" }

const (
	// resetStateMayReset indicates a client streamsMap whose initial (0-RTT)
	// maps may still be reset via ResetFor0RTT.
	resetStateMayReset uint32 = iota
	// resetStateSettled indicates handshake completion (or server perspective):
	// ResetFor0RTT will never run, so stream callbacks bypass resetMu lock-free.
	resetStateSettled
	// resetStateRejected indicates ResetFor0RTT ran: stale gen-0 callbacks are
	// dropped lock-free, and post-reset maps invoke m.sender directly.
	resetStateRejected
)

type streamsMap struct {
	ctx         context.Context // not used for cancellations, but carries the values associated with the connection
	perspective protocol.Perspective

	maxIncomingBidiStreams uint64
	maxIncomingUniStreams  uint64

	sender            streamSender
	queueControlFrame func(wire.Frame)
	newFlowController func(protocol.StreamID) flowcontrol.StreamFlowController

	mutex sync.Mutex
	// resetMu serializes ResetFor0RTT against gen-0 resetGuardSender callbacks
	// while resetState == resetStateMayReset.
	resetMu             sync.RWMutex
	resetState          atomic.Uint32
	outgoingBidiStreams *outgoingStreamsMap[streamI]
	outgoingUniStreams  *outgoingStreamsMap[sendStreamI]
	incomingBidiStreams *incomingStreamsMap[streamI]
	incomingUniStreams  *incomingStreamsMap[receiveStreamI]
	capabilityCallback  func(n int64)
	reset               bool
}

// resetGuardSender guards client gen-0 streams created before handshake
// completion against a concurrent ResetFor0RTT. Once the handshake completes
// (resetStateSettled) or 0-RTT is rejected (resetStateRejected), callbacks
// take a lock-free atomic fast path without touching resetMu.
type resetGuardSender struct {
	streamSender
	sm *streamsMap
}

func (g resetGuardSender) onHasConnectionData() {
	switch g.sm.resetState.Load() {
	case resetStateSettled:
		g.streamSender.onHasConnectionData()
		return
	case resetStateRejected:
		return
	}
	g.sm.resetMu.RLock()
	if g.sm.resetState.Load() != resetStateRejected {
		g.streamSender.onHasConnectionData()
	}
	g.sm.resetMu.RUnlock()
}

func (g resetGuardSender) onHasStreamData(id protocol.StreamID, str sendStreamI) {
	switch g.sm.resetState.Load() {
	case resetStateSettled:
		g.streamSender.onHasStreamData(id, str)
		return
	case resetStateRejected:
		return
	}
	g.sm.resetMu.RLock()
	if g.sm.resetState.Load() != resetStateRejected {
		g.streamSender.onHasStreamData(id, str)
	}
	g.sm.resetMu.RUnlock()
}

func (g resetGuardSender) updateStreamPriority(id protocol.StreamID) {
	switch g.sm.resetState.Load() {
	case resetStateSettled:
		g.streamSender.updateStreamPriority(id)
		return
	case resetStateRejected:
		return
	}
	g.sm.resetMu.RLock()
	if g.sm.resetState.Load() != resetStateRejected {
		g.streamSender.updateStreamPriority(id)
	}
	g.sm.resetMu.RUnlock()
}

func (g resetGuardSender) onHasStreamControlFrame(id protocol.StreamID, str streamControlFrameGetter) {
	switch g.sm.resetState.Load() {
	case resetStateSettled:
		g.streamSender.onHasStreamControlFrame(id, str)
		return
	case resetStateRejected:
		return
	}
	g.sm.resetMu.RLock()
	if g.sm.resetState.Load() != resetStateRejected {
		g.streamSender.onHasStreamControlFrame(id, str)
	}
	g.sm.resetMu.RUnlock()
}

func (g resetGuardSender) onStreamCompleted(id protocol.StreamID) {
	switch g.sm.resetState.Load() {
	case resetStateSettled:
		g.streamSender.onStreamCompleted(id)
		return
	case resetStateRejected:
		return
	}
	g.sm.resetMu.RLock()
	if g.sm.resetState.Load() != resetStateRejected {
		g.streamSender.onStreamCompleted(id)
	}
	g.sm.resetMu.RUnlock()
}

var _ streamManager = &streamsMap{}

func newStreamsMap(
	ctx context.Context,
	sender streamSender,
	queueControlFrame func(wire.Frame),
	newFlowController func(protocol.StreamID) flowcontrol.StreamFlowController,
	maxIncomingBidiStreams uint64,
	maxIncomingUniStreams uint64,
	perspective protocol.Perspective,
	capabilityCallback func(n int64),
) *streamsMap {
	m := &streamsMap{
		ctx:                    ctx,
		perspective:            perspective,
		queueControlFrame:      queueControlFrame,
		newFlowController:      newFlowController,
		maxIncomingBidiStreams: maxIncomingBidiStreams,
		maxIncomingUniStreams:  maxIncomingUniStreams,
		sender:                 sender,
		capabilityCallback:     capabilityCallback,
	}
	if perspective == protocol.PerspectiveServer {
		m.resetState.Store(resetStateSettled)
	}
	m.initMaps()
	return m
}

func (m *streamsMap) setHandshakeComplete() {
	m.resetState.CompareAndSwap(resetStateMayReset, resetStateSettled)
}

func (m *streamsMap) initMaps() {
	sender := m.sender
	if m.resetState.Load() == resetStateMayReset {
		sender = resetGuardSender{streamSender: m.sender, sm: m}
	}
	m.outgoingBidiStreams = newOutgoingStreamsMap(
		protocol.StreamTypeBidi,
		func(num protocol.StreamNum) streamI {
			id := num.StreamID(protocol.StreamTypeBidi, m.perspective)
			return newStream(m.ctx, id, sender, m.newFlowController(id))
		},
		m.queueControlFrame,
		m.capabilityCallback,
	)
	m.incomingBidiStreams = newIncomingStreamsMap(
		protocol.StreamTypeBidi,
		func(num protocol.StreamNum) streamI {
			id := num.StreamID(protocol.StreamTypeBidi, m.perspective.Opposite())
			return newStream(m.ctx, id, sender, m.newFlowController(id))
		},
		m.maxIncomingBidiStreams,
		m.queueControlFrame,
	)
	m.outgoingUniStreams = newOutgoingStreamsMap(
		protocol.StreamTypeUni,
		func(num protocol.StreamNum) sendStreamI {
			id := num.StreamID(protocol.StreamTypeUni, m.perspective)
			return newSendStream(m.ctx, id, sender, m.newFlowController(id))
		},
		m.queueControlFrame,
		m.capabilityCallback,
	)
	m.incomingUniStreams = newIncomingStreamsMap(
		protocol.StreamTypeUni,
		func(num protocol.StreamNum) receiveStreamI {
			id := num.StreamID(protocol.StreamTypeUni, m.perspective.Opposite())
			return newReceiveStream(id, sender, m.newFlowController(id))
		},
		m.maxIncomingUniStreams,
		m.queueControlFrame,
	)
}

func (m *streamsMap) OpenStream() (Stream, error) {
	m.mutex.Lock()
	reset := m.reset
	mm := m.outgoingBidiStreams
	m.mutex.Unlock()
	if reset {
		return nil, Err0RTTRejected
	}
	str, err := mm.OpenStream()
	return str, convertStreamError(err, protocol.StreamTypeBidi, m.perspective)
}

func (m *streamsMap) OpenStreamSync(ctx context.Context) (Stream, error) {
	m.mutex.Lock()
	reset := m.reset
	mm := m.outgoingBidiStreams
	m.mutex.Unlock()
	if reset {
		return nil, Err0RTTRejected
	}
	str, err := mm.OpenStreamSync(ctx)
	return str, convertStreamError(err, protocol.StreamTypeBidi, m.perspective)
}

func (m *streamsMap) OpenUniStream() (SendStream, error) {
	m.mutex.Lock()
	reset := m.reset
	mm := m.outgoingUniStreams
	m.mutex.Unlock()
	if reset {
		return nil, Err0RTTRejected
	}
	str, err := mm.OpenStream()
	return str, convertStreamError(err, protocol.StreamTypeUni, m.perspective)
}

func (m *streamsMap) OpenUniStreamSync(ctx context.Context) (SendStream, error) {
	m.mutex.Lock()
	reset := m.reset
	mm := m.outgoingUniStreams
	m.mutex.Unlock()
	if reset {
		return nil, Err0RTTRejected
	}
	str, err := mm.OpenStreamSync(ctx)
	return str, convertStreamError(err, protocol.StreamTypeUni, m.perspective)
}

func (m *streamsMap) AcceptStream(ctx context.Context) (Stream, error) {
	m.mutex.Lock()
	reset := m.reset
	mm := m.incomingBidiStreams
	m.mutex.Unlock()
	if reset {
		return nil, Err0RTTRejected
	}
	str, err := mm.AcceptStream(ctx)
	return str, convertStreamError(err, protocol.StreamTypeBidi, m.perspective.Opposite())
}

func (m *streamsMap) AcceptUniStream(ctx context.Context) (ReceiveStream, error) {
	m.mutex.Lock()
	reset := m.reset
	mm := m.incomingUniStreams
	m.mutex.Unlock()
	if reset {
		return nil, Err0RTTRejected
	}
	str, err := mm.AcceptStream(ctx)
	return str, convertStreamError(err, protocol.StreamTypeUni, m.perspective.Opposite())
}

func (m *streamsMap) DeleteStream(id protocol.StreamID) error {
	num := id.StreamNum()
	m.mutex.Lock()
	switch id.Type() {
	case protocol.StreamTypeUni:
		if id.InitiatedBy() == m.perspective {
			mm := m.outgoingUniStreams
			m.mutex.Unlock()
			return convertStreamError(mm.DeleteStream(num), protocol.StreamTypeUni, m.perspective)
		}
		mm := m.incomingUniStreams
		m.mutex.Unlock()
		return convertStreamError(mm.DeleteStream(num), protocol.StreamTypeUni, m.perspective.Opposite())
	case protocol.StreamTypeBidi:
		if id.InitiatedBy() == m.perspective {
			mm := m.outgoingBidiStreams
			m.mutex.Unlock()
			return convertStreamError(mm.DeleteStream(num), protocol.StreamTypeBidi, m.perspective)
		}
		mm := m.incomingBidiStreams
		m.mutex.Unlock()
		return convertStreamError(mm.DeleteStream(num), protocol.StreamTypeBidi, m.perspective.Opposite())
	}
	m.mutex.Unlock()
	panic("")
}

func (m *streamsMap) GetOrOpenReceiveStream(id protocol.StreamID) (receiveStreamI, error) {
	str, err := m.getOrOpenReceiveStream(id)
	if err != nil {
		errCode := qerr.StreamStateError
		if fse, ok := err.(formattedStreamError); ok && fse.errCode != 0 {
			errCode = fse.errCode
		}
		return nil, &qerr.TransportError{
			ErrorCode:    errCode,
			ErrorMessage: err.Error(),
		}
	}
	return str, nil
}

func (m *streamsMap) getOrOpenReceiveStream(id protocol.StreamID) (receiveStreamI, error) {
	num := id.StreamNum()
	switch id.Type() {
	case protocol.StreamTypeUni:
		if id.InitiatedBy() == m.perspective {
			// an outgoing unidirectional stream is a send stream, not a receive stream
			return nil, fmt.Errorf("peer attempted to open receive stream %d", id)
		}
		str, err := m.incomingUniStreams.GetOrOpenStream(num)
		return str, convertStreamError(err, protocol.StreamTypeUni, m.perspective.Opposite())
	case protocol.StreamTypeBidi:
		var str receiveStreamI
		var err error
		if id.InitiatedBy() == m.perspective {
			str, err = m.outgoingBidiStreams.GetStream(num)
		} else {
			str, err = m.incomingBidiStreams.GetOrOpenStream(num)
		}
		return str, convertStreamError(err, protocol.StreamTypeBidi, id.InitiatedBy())
	}
	panic("")
}

func (m *streamsMap) GetOrOpenSendStream(id protocol.StreamID) (sendStreamI, error) {
	str, err := m.getOrOpenSendStream(id)
	if err != nil {
		errCode := qerr.StreamStateError
		if fse, ok := err.(formattedStreamError); ok && fse.errCode != 0 {
			errCode = fse.errCode
		}
		return nil, &qerr.TransportError{
			ErrorCode:    errCode,
			ErrorMessage: err.Error(),
		}
	}
	return str, nil
}

func (m *streamsMap) getOrOpenSendStream(id protocol.StreamID) (sendStreamI, error) {
	num := id.StreamNum()
	switch id.Type() {
	case protocol.StreamTypeUni:
		if id.InitiatedBy() == m.perspective {
			str, err := m.outgoingUniStreams.GetStream(num)
			return str, convertStreamError(err, protocol.StreamTypeUni, m.perspective)
		}
		// an incoming unidirectional stream is a receive stream, not a send stream
		return nil, fmt.Errorf("peer attempted to open send stream %d", id)
	case protocol.StreamTypeBidi:
		var str sendStreamI
		var err error
		if id.InitiatedBy() == m.perspective {
			str, err = m.outgoingBidiStreams.GetStream(num)
		} else {
			str, err = m.incomingBidiStreams.GetOrOpenStream(num)
		}
		return str, convertStreamError(err, protocol.StreamTypeBidi, id.InitiatedBy())
	}
	panic("")
}

func (m *streamsMap) HandleMaxStreamsFrame(f *wire.MaxStreamsFrame) {
	switch f.Type {
	case protocol.StreamTypeUni:
		m.outgoingUniStreams.SetMaxStream(f.MaxStreamNum)
	case protocol.StreamTypeBidi:
		m.outgoingBidiStreams.SetMaxStream(f.MaxStreamNum)
	}
}

func (m *streamsMap) UpdateLimits(p *wire.TransportParameters) {
	m.outgoingBidiStreams.UpdateSendWindow(p.InitialMaxStreamDataBidiRemote)
	m.outgoingBidiStreams.SetMaxStream(p.MaxBidiStreamNum)
	m.outgoingUniStreams.UpdateSendWindow(p.InitialMaxStreamDataUni)
	m.outgoingUniStreams.SetMaxStream(p.MaxUniStreamNum)
}

func (m *streamsMap) CloseWithError(err error) {
	m.outgoingBidiStreams.CloseWithError(err)
	m.outgoingUniStreams.CloseWithError(err)
	m.incomingBidiStreams.CloseWithError(err)
	m.incomingUniStreams.CloseWithError(err)
}

// ResetFor0RTT resets is used when 0-RTT is rejected. In that case, the streams maps are
// 1. closed with an Err0RTTRejected, making calls to Open{Uni}Stream{Sync} / Accept{Uni}Stream return that error.
// 2. reset to their initial state, such that we can immediately process new incoming stream data.
// Afterwards, calls to Open{Uni}Stream{Sync} / Accept{Uni}Stream will continue to return the error,
// until UseResetMaps() has been called.
func (m *streamsMap) ResetFor0RTT() {
	m.resetMu.Lock()
	m.mutex.Lock()
	m.reset = true
	m.resetState.Store(resetStateRejected)
	oldOutBidi := m.outgoingBidiStreams
	oldOutUni := m.outgoingUniStreams
	oldInBidi := m.incomingBidiStreams
	oldInUni := m.incomingUniStreams
	m.initMaps()
	m.mutex.Unlock()
	m.resetMu.Unlock()

	// Close the superseded 0-RTT maps outside resetMu/m.mutex so we never nest
	// stream locks under resetMu (inverting stream.mutex -> resetMu.RLock).
	oldOutBidi.CloseWithError(Err0RTTRejected)
	oldOutUni.CloseWithError(Err0RTTRejected)
	oldInBidi.CloseWithError(Err0RTTRejected)
	oldInUni.CloseWithError(Err0RTTRejected)
}

func (m *streamsMap) UseResetMaps() {
	m.mutex.Lock()
	m.reset = false
	m.mutex.Unlock()
}
