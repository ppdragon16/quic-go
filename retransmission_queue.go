package quic

import (
	"fmt"

	"github.com/daeuniverse/quic-go/internal/ackhandler"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/wire"
)

type retransmissionQueue struct {
	initial           retransmitDeque[wire.Frame]
	initialCryptoData retransmitDeque[*wire.CryptoFrame]

	handshake           retransmitDeque[wire.Frame]
	handshakeCryptoData retransmitDeque[*wire.CryptoFrame]

	appData retransmitDeque[wire.Frame]
}

type retransmitDeque[T any] struct {
	buf  []T
	head int
}

func (d *retransmitDeque[T]) push(v T) {
	d.buf = append(d.buf, v)
}

func (d *retransmitDeque[T]) len() int {
	return len(d.buf) - d.head
}

func (d *retransmitDeque[T]) peek() T {
	return d.buf[d.head]
}

func (d *retransmitDeque[T]) pop() {
	var zero T
	d.buf[d.head] = zero
	d.head++
	if d.head == len(d.buf) {
		d.buf = d.buf[:0]
		d.head = 0
		return
	}
	if d.head >= 16 && d.head*2 >= cap(d.buf) {
		n := copy(d.buf, d.buf[d.head:])
		clear(d.buf[n:])
		d.buf = d.buf[:n]
		d.head = 0
	}
}

func (d *retransmitDeque[T]) drop() {
	d.buf = nil
	d.head = 0
}

func newRetransmissionQueue() *retransmissionQueue {
	return &retransmissionQueue{}
}

// AddPing queues a ping.
// It is used when a probe packet needs to be sent
func (q *retransmissionQueue) AddPing(encLevel protocol.EncryptionLevel) {
	//nolint:exhaustive // Cannot send probe packets for 0-RTT.
	switch encLevel {
	case protocol.EncryptionInitial:
		q.addInitial(&wire.PingFrame{})
	case protocol.EncryptionHandshake:
		q.addHandshake(&wire.PingFrame{})
	case protocol.Encryption1RTT:
		q.addAppData(&wire.PingFrame{})
	default:
		panic("unexpected encryption level")
	}
}

func (q *retransmissionQueue) addInitial(f wire.Frame) {
	if cf, ok := f.(*wire.CryptoFrame); ok {
		q.initialCryptoData.push(cf)
		return
	}
	q.initial.push(f)
}

func (q *retransmissionQueue) addHandshake(f wire.Frame) {
	if cf, ok := f.(*wire.CryptoFrame); ok {
		q.handshakeCryptoData.push(cf)
		return
	}
	q.handshake.push(f)
}

func (q *retransmissionQueue) HasInitialData() bool {
	return q.initialCryptoData.len() > 0 || q.initial.len() > 0
}

func (q *retransmissionQueue) HasHandshakeData() bool {
	return q.handshakeCryptoData.len() > 0 || q.handshake.len() > 0
}

func (q *retransmissionQueue) HasAppData() bool {
	return q.appData.len() > 0
}

func (q *retransmissionQueue) addAppData(f wire.Frame) {
	if _, ok := f.(*wire.StreamFrame); ok {
		panic("STREAM frames are handled with their respective streams.")
	}
	q.appData.push(f)
}

func (q *retransmissionQueue) GetInitialFrame(maxLen protocol.ByteCount, v protocol.Version) wire.Frame {
	if q.initialCryptoData.len() > 0 {
		f := q.initialCryptoData.peek()
		newFrame, needsSplit := f.MaybeSplitOffFrame(maxLen, v)
		if newFrame == nil && !needsSplit { // the whole frame fits
			q.initialCryptoData.pop()
			return f
		}
		if newFrame != nil { // frame was split. Leave the original frame in the queue.
			return newFrame
		}
	}
	if q.initial.len() == 0 {
		return nil
	}
	f := q.initial.peek()
	if f.Length(v) > maxLen {
		return nil
	}
	q.initial.pop()
	return f
}

func (q *retransmissionQueue) GetHandshakeFrame(maxLen protocol.ByteCount, v protocol.Version) wire.Frame {
	if q.handshakeCryptoData.len() > 0 {
		f := q.handshakeCryptoData.peek()
		newFrame, needsSplit := f.MaybeSplitOffFrame(maxLen, v)
		if newFrame == nil && !needsSplit { // the whole frame fits
			q.handshakeCryptoData.pop()
			return f
		}
		if newFrame != nil { // frame was split. Leave the original frame in the queue.
			return newFrame
		}
	}
	if q.handshake.len() == 0 {
		return nil
	}
	f := q.handshake.peek()
	if f.Length(v) > maxLen {
		return nil
	}
	q.handshake.pop()
	return f
}

func (q *retransmissionQueue) GetAppDataFrame(maxLen protocol.ByteCount, v protocol.Version) wire.Frame {
	if q.appData.len() == 0 {
		return nil
	}
	f := q.appData.peek()
	if f.Length(v) > maxLen {
		return nil
	}
	q.appData.pop()
	return f
}

func (q *retransmissionQueue) DropPackets(encLevel protocol.EncryptionLevel) {
	//nolint:exhaustive // Can only drop Initial and Handshake packet number space.
	switch encLevel {
	case protocol.EncryptionInitial:
		q.initial.drop()
		q.initialCryptoData.drop()
	case protocol.EncryptionHandshake:
		q.handshake.drop()
		q.handshakeCryptoData.drop()
	default:
		panic(fmt.Sprintf("unexpected encryption level: %s", encLevel))
	}
}

func (q *retransmissionQueue) InitialAckHandler() ackhandler.FrameHandler {
	return (*retransmissionQueueInitialAckHandler)(q)
}

func (q *retransmissionQueue) HandshakeAckHandler() ackhandler.FrameHandler {
	return (*retransmissionQueueHandshakeAckHandler)(q)
}

func (q *retransmissionQueue) AppDataAckHandler() ackhandler.FrameHandler {
	return (*retransmissionQueueAppDataAckHandler)(q)
}

type retransmissionQueueInitialAckHandler retransmissionQueue

func (q *retransmissionQueueInitialAckHandler) OnAcked(wire.Frame) {}
func (q *retransmissionQueueInitialAckHandler) OnLost(f wire.Frame) {
	(*retransmissionQueue)(q).addInitial(f)
}

type retransmissionQueueHandshakeAckHandler retransmissionQueue

func (q *retransmissionQueueHandshakeAckHandler) OnAcked(wire.Frame) {}
func (q *retransmissionQueueHandshakeAckHandler) OnLost(f wire.Frame) {
	(*retransmissionQueue)(q).addHandshake(f)
}

type retransmissionQueueAppDataAckHandler retransmissionQueue

func (q *retransmissionQueueAppDataAckHandler) OnAcked(f wire.Frame) {
	if msd, ok := f.(*wire.MaxStreamDataFrame); ok {
		wire.PutMaxStreamDataFrame(msd)
	}
}
func (q *retransmissionQueueAppDataAckHandler) OnLost(f wire.Frame) {
	(*retransmissionQueue)(q).addAppData(f)
}
