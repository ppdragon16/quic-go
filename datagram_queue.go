package quic

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/utils/ringbuffer"
	"github.com/daeuniverse/quic-go/internal/wire"
	quicpool "github.com/daeuniverse/quic-go/pool"
	"github.com/daeuniverse/quic-go/quicvarint"
)

const (
	// Initial and maximum send queue capacities. The queue starts at the
	// initial size and grows once to the maximum on first overflow, avoiding
	// both wasteful pre-allocation for idle connections and head-of-line
	// blocking under load (e.g. when the pacer or cwnd throttles sending
	// during concurrent TCP traffic).
	initDatagramSendQueueLen = 32
	maxDatagramSendQueueLen  = 128
	// Initial and maximum receive queue capacities. The queue starts at the
	// initial size and grows once to the maximum on first overflow, absorbing
	// bursts (game server explosions, mass player events) without silent drops.
	initDatagramRcvQueueLen = 128
	maxDatagramRcvQueueLen  = 512
)

// datagramSendQueueFullTimeout bounds how long Add waits on a full send queue
// before dropping the datagram and returning ErrDatagramQueueFullTimeout. It
// is a var so tests can shorten the wait.
//
// The timeout is an absolute deadline from the first blocked wait (never reset
// by partial dequeue notifications) so a chronically full queue or black-holed
// path cannot park a sender indefinitely. 5s stays above a transient congestion
// burst (cwnd collapse and recovery are RTT-scale) and well below the 30s idle
// timeout.
var datagramSendQueueFullTimeout = 5 * time.Second

// ErrDatagramQueueFullTimeout is returned by Add when the send queue stayed
// full for datagramSendQueueFullTimeout. The datagram was dropped and the
// connection is still alive; callers may retry with a later datagram, or treat
// the error as a signal that the transport is stalled and retire it.
var ErrDatagramQueueFullTimeout = errors.New("datagram send queue full: timed out")

// The receive-side DATAGRAM buffers come from the injected buffer pool
// (quicpool.GetBuffer / quicpool.PutBuffer): dae points those at its size-class
// pool, so a datagram takes a buffer of its own payload size class and is
// accounted, budgeted and swept there. Incoming DATAGRAM frames are copied out
// of the packet buffer into one of these, handed to ReceiveDatagram, and
// returned via ReleaseDatagram.

type datagramQueue struct {
	sendMx       sync.Mutex
	sendQueue    ringbuffer.RingBuffer[[]byte]
	sendLen      atomic.Int32  // fast-path mirror of sendQueue.Len() for lock-free Peek()
	sendWaiters  atomic.Int32  // number of Add goroutines blocked on sent
	sent         chan struct{} // used to notify Add that a datagram was dequeued
	rejected0RTT bool          // set on 0-RTT rejection until NextConnection calls UseResetMaps

	rcvMx      sync.Mutex
	rcvQueue   ringbuffer.RingBuffer[[]byte]
	rcvLen     atomic.Int32  // fast-path mirror of rcvQueue.Len() to skip GetBuffer+copy when full
	rcvWaiters atomic.Int32  // number of Receive goroutines blocked on rcvd
	rcvd       chan struct{} // used to notify Receive that a new datagram was received

	closeErr error
	closed   chan struct{}

	hasData func()

	logger utils.Logger
}

func newDatagramQueue(hasData func(), logger utils.Logger) *datagramQueue {
	q := &datagramQueue{
		hasData: hasData,
		rcvd:    make(chan struct{}, 1),
		sent:    make(chan struct{}, 1),
		closed:  make(chan struct{}),
		logger:  logger,
		// Both sendQueue and rcvQueue are allocated lazily on first use:
		// connections that never send/receive DATAGRAM frames pay zero ring
		// backing memory.
	}
	return q
}

// datagramWireLen returns the wire length of a length-prefixed DATAGRAM frame
// (type 0x31) carrying a payload of dataLen bytes.
func datagramWireLen(dataLen int) protocol.ByteCount {
	return 1 + protocol.ByteCount(quicvarint.Len(uint64(dataLen))) + protocol.ByteCount(dataLen)
}

func putDatagramBuf(data []byte) {
	if data != nil {
		quicpool.PutBuffer(data)
	}
}

// Add queues a new DATAGRAM payload (always sent with frame type 0x31 and
// length prefix) for sending.
// The send queue starts at initDatagramSendQueueLen entries and grows once
// to maxDatagramSendQueueLen on first overflow. Once the maximum is reached,
// Add blocks until space is available or datagramSendQueueFullTimeout elapses,
// whichever comes first. The timeout is a wall-clock deadline from the first
// blocked wait: a trickle of Pop/sent notifications must not reset it, or a
// chronically full queue would park the sender indefinitely.
func (h *datagramQueue) Add(data []byte) error {
	h.sendMx.Lock()

	// Absolute deadline from the first blocked wait; the timer is created
	// once and never reset, so dequeue notifications cannot extend the
	// wait. Stopped in defer on the way out.
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		// Fail fast when the connection closed while this Add was waiting
		// for the mutex: a frame queued after CloseWithError's drain would
		// otherwise be dropped silently while Add reports success.
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			putDatagramBuf(data)
			return h.closeErr
		default:
		}
		if h.rejected0RTT {
			relay := h.sendWaiters.Load() > 0
			h.sendMx.Unlock()
			if relay {
				select {
				case h.sent <- struct{}{}:
				default:
				}
			}
			putDatagramBuf(data)
			return Err0RTTRejected
		}
		if h.sendQueue.Cap() == 0 {
			h.sendQueue.Init(initDatagramSendQueueLen)
		}
		if h.sendQueue.Len() < h.sendQueue.Cap() {
			h.sendQueue.PushBack(data)
			h.sendLen.Store(int32(h.sendQueue.Len()))
			relay := h.sendQueue.Len() < h.sendQueue.Cap() && h.sendWaiters.Load() > 0
			h.sendMx.Unlock()
			if relay {
				select {
				case h.sent <- struct{}{}:
				default:
				}
			}
			h.hasData()
			return nil
		}
		// Queue at current capacity — try one-time expansion.
		if h.sendQueue.Cap() < maxDatagramSendQueueLen {
			h.sendQueue.GrowTo(maxDatagramSendQueueLen)
			continue
		}
		// Already at absolute maximum — block.
		select {
		case <-h.sent: // drain the queue so we don't loop immediately
		default:
		}
		h.sendWaiters.Add(1)
		h.sendMx.Unlock()

		if timer == nil {
			timer = time.NewTimer(datagramSendQueueFullTimeout)
		}

		select {
		case <-h.closed:
			h.sendWaiters.Add(-1)
			// Connection closed while blocked on a full queue; the payload was
			// never packed, so nothing references it: return it to the pool.
			putDatagramBuf(data)
			return h.closeErr
		case <-h.sent:
			h.sendWaiters.Add(-1)
		case <-timer.C:
			h.sendWaiters.Add(-1)
			// Queue stayed full with nothing dequeued for the whole timeout:
			// the transport is stalled, not merely backpressured. Drop this
			// datagram and surface a bounded error instead of parking forever.
			// The payload was never packed: return it to the pool.
			putDatagramBuf(data)
			return ErrDatagramQueueFullTimeout
		}
		h.sendMx.Lock()
	}
}

// HasData reports lock-free whether at least one DATAGRAM frame is queued for sending.
func (h *datagramQueue) HasData() bool {
	return h.sendLen.Load() > 0
}

// PeekNextLen returns the wire length of the next queued DATAGRAM frame,
// or 0 if no frame is queued.
func (h *datagramQueue) PeekNextLen(_ protocol.Version) protocol.ByteCount {
	if h.sendLen.Load() == 0 {
		return 0
	}
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return 0
	}
	return datagramWireLen(len(h.sendQueue.PeekFront()))
}

// Peek gets the next DATAGRAM payload for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() []byte {
	if h.sendLen.Load() == 0 {
		return nil
	}
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

func (h *datagramQueue) Pop() {
	h.sendMx.Lock()
	_ = h.sendQueue.PopFront()
	h.sendLen.Store(int32(h.sendQueue.Len()))
	notify := h.sendWaiters.Load() > 0
	h.sendMx.Unlock()
	if notify {
		select {
		case h.sent <- struct{}{}:
		default:
		}
	}
}

// PopForPacking checks and pops the front datagram under a single mutex
// acquisition. If its wire length fits within maxLen, it is returned with ok=true
// and the caller owns returning the buffer via quicpool.PutBuffer. Otherwise,
// if dropIfTooLarge is true, it is popped and released to the pool.
func (h *datagramQueue) PopForPacking(maxLen protocol.ByteCount, dropIfTooLarge bool) ([]byte, bool) {
	if h.sendLen.Load() == 0 {
		return nil, false
	}
	h.sendMx.Lock()
	if h.sendQueue.Empty() {
		h.sendMx.Unlock()
		return nil, false
	}
	d := h.sendQueue.PeekFront()
	if datagramWireLen(len(d)) <= maxLen {
		_ = h.sendQueue.PopFront()
		h.sendLen.Store(int32(h.sendQueue.Len()))
		notify := h.sendWaiters.Load() > 0
		h.sendMx.Unlock()
		if notify {
			select {
			case h.sent <- struct{}{}:
			default:
			}
		}
		return d, true
	}
	if !dropIfTooLarge {
		h.sendMx.Unlock()
		return nil, false
	}
	_ = h.sendQueue.PopFront()
	h.sendLen.Store(int32(h.sendQueue.Len()))
	notify := h.sendWaiters.Load() > 0
	h.sendMx.Unlock()
	if notify {
		select {
		case h.sent <- struct{}{}:
		default:
		}
	}
	putDatagramBuf(d)
	return nil, false
}

// HandleDatagramFrame handles a received DATAGRAM frame.
// The receive queue starts at initDatagramRcvQueueLen entries and grows once
// to maxDatagramRcvQueueLen on first overflow. Once the maximum is reached,
// incoming datagrams are silently dropped.
// HandleDatagramFrame does not retain f or f.Data; callers (such as FrameParser)
// may reuse f immediately after it returns.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	payloadLen := len(f.Data)
	if h.rcvLen.Load() >= maxDatagramRcvQueueLen {
		if h.logger.Debug() {
			h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", payloadLen)
		}
		return
	}
	buf := quicpool.GetBuffer(payloadLen)
	copy(buf, f.Data)
	var queued bool
	var notify bool
	h.rcvMx.Lock()
	if h.rcvQueue.Cap() == 0 {
		// First datagram for this connection: allocate the receive ring at its
		// initial size, so steady-state enqueue does not trigger slice growth.
		h.rcvQueue.Init(initDatagramRcvQueueLen)
	}
	if h.rcvQueue.Len() < h.rcvQueue.Cap() {
		h.rcvQueue.PushBack(buf)
		h.rcvLen.Store(int32(h.rcvQueue.Len()))
		queued = true
		notify = h.rcvWaiters.Load() > 0
	} else if h.rcvQueue.Cap() < maxDatagramRcvQueueLen {
		// Queue at current capacity — one-time expansion.
		h.rcvQueue.GrowTo(maxDatagramRcvQueueLen)
		h.rcvQueue.PushBack(buf)
		h.rcvLen.Store(int32(h.rcvQueue.Len()))
		queued = true
		notify = h.rcvWaiters.Load() > 0
	}
	h.rcvMx.Unlock()
	if notify {
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	if !queued {
		// The queue is at its cap: the datagram is dropped, but the receive
		// pool buffer must still be returned (ReleaseDatagram never runs for
		// a datagram nobody received).
		quicpool.PutBuffer(buf)
		if h.logger.Debug() {
			h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", payloadLen)
		}
	}
}

// ReleaseDatagram returns a datagram previously handed out by Receive back to
// the pool. Callers MUST call this exactly once per datagram after they are
// done with the buffer. It is a no-op for buffers that were not pooled (e.g.
// ones whose size exceeded the pool cap at receive time).
func (h *datagramQueue) ReleaseDatagram(data []byte) {
	if data == nil {
		return
	}
	// The class pool ignores slices whose capacity is not a size class (e.g. a
	// caller-supplied or oversized buffer), so no guard is needed here.
	quicpool.PutBuffer(data)
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	for {
		h.rcvMx.Lock()
		if !h.rcvQueue.Empty() {
			data := h.rcvQueue.PopFront()
			h.rcvLen.Store(int32(h.rcvQueue.Len()))
			relay := !h.rcvQueue.Empty() && h.rcvWaiters.Load() > 0
			h.rcvMx.Unlock()
			if relay {
				select {
				case h.rcvd <- struct{}{}:
				default:
				}
			}
			return data, nil
		}
		h.rcvWaiters.Add(1)
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
			h.rcvWaiters.Add(-1)
			continue
		case <-h.closed:
			h.rcvWaiters.Add(-1)
			return nil, h.closeErr
		case <-ctx.Done():
			h.rcvWaiters.Add(-1)
			return nil, ctx.Err()
		}
	}
}

// Handle0RTTRejection drains any 0-RTT DATAGRAM frames queued before the
// server rejected 0-RTT so they are never leaked into 1-RTT packets, and
// causes subsequent Add calls to fail with Err0RTTRejected until
// UseResetMaps is called via NextConnection.
func (h *datagramQueue) Handle0RTTRejection() {
	h.sendMx.Lock()
	h.rejected0RTT = true
	for !h.sendQueue.Empty() {
		putDatagramBuf(h.sendQueue.PopFront())
	}
	h.sendLen.Store(0)
	relay := h.sendWaiters.Load() > 0
	h.sendMx.Unlock()
	if relay {
		select {
		case h.sent <- struct{}{}:
		default:
		}
	}
}

// UseResetMaps re-enables datagram sending after 0-RTT rejection once the
// caller advances to the 1-RTT connection via NextConnection.
func (h *datagramQueue) UseResetMaps() {
	h.sendMx.Lock()
	h.rejected0RTT = false
	h.sendMx.Unlock()
}

func (h *datagramQueue) CloseWithError(e error) {
	h.closeErr = e
	close(h.closed)
	// Drain queued frames/buffers so they are released instead of sitting
	// until GC. Packer and Receive stop after the connection run loop
	// exits, so nothing else will consume these entries.
	h.sendMx.Lock()
	// Queued send frames were never packed, so nothing references them:
	// return them to the pool.
	for !h.sendQueue.Empty() {
		putDatagramBuf(h.sendQueue.PopFront())
	}
	h.sendLen.Store(0)
	h.sendMx.Unlock()
	h.rcvMx.Lock()
	for !h.rcvQueue.Empty() {
		quicpool.PutBuffer(h.rcvQueue.PopFront())
	}
	h.rcvLen.Store(0)
	h.rcvMx.Unlock()
}
