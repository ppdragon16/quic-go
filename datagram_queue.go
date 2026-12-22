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
	// maxDatagramBufPoolLen bounds how many receive buffers are retained for
	// reuse. It must cover the worst-case in-flight depth, not just this
	// queue: the MASQUE consumer adds another maxUDPFlows*4 (=512) slots of
	// readCh on top of maxDatagramRcvQueueLen, so a burst can hold >1024
	// buffers. With a 256-slot pool every datagram beyond 256 in flight
	// allocated on Get and was dropped on Put — a permanent per-datagram
	// allocation treadmill (117MB cumulative in a MASQUE-relay heap profile).
	// 1024 x 1452B = ~1.5MB worst-case retention.
	maxDatagramBufPoolLen = 1024
)

// datagramSendQueueFullTimeout bounds how long Add waits on a full send queue
// before dropping the datagram and returning ErrDatagramQueueFullTimeout. It
// is a var so tests can shorten the wait.
//
// The timer measures the length of a *zero-drain* stall: every datagram that
// is dequeued (h.sent) resets it, so slow-but-steady backpressure never trips
// it — only a queue that stays full with nothing sent for the whole interval
// does. Note that congestion-limited packing never drains this queue at all:
// SendAck packs an ACK-only packet, and composeNextPacket returns before the
// DATAGRAM handling, so a peer that stops ACKing leaves a full queue undrained
// while the retransmission timeout backs off (each PTO doubles the interval).
// The timeout is therefore both the bound on a black-holed path and the bound
// on how long the writing goroutine blocks; 5s stays above a transient
// congestion burst (cwnd collapse and recovery are RTT-scale) and well below
// the 30s idle timeout (see hy2 defaultMaxIdleTimeout), which is receive-side
// and masked by keep-alives while the peer is reachable.
var datagramSendQueueFullTimeout = 5 * time.Second

// ErrDatagramQueueFullTimeout is returned by Add when the send queue stayed
// full for datagramSendQueueFullTimeout. The datagram was dropped and the
// connection is still alive; callers may retry with a later datagram, or treat
// the error as a signal that the transport is stalled and retire it.
var ErrDatagramQueueFullTimeout = errors.New("datagram send queue full: timed out")

// datagramBufPool recycles the receive-side datagram buffers. Incoming
// DATAGRAM frames are copied out of the packet buffer into one of these,
// handed to ReceiveDatagram, and returned via ReleaseDatagram. Without the
// pool, every inbound datagram allocates (line-rate UDP relay = constant GC
// pressure); with it, buffers are reused and only the ones actually in flight
// are live.
//
// A sharded, bounded LIFO pool (utils.Pool) is used instead of sync.Pool or a
// single channel: sync.Pool boxes []byte into an interface on every Put/Get and
// is emptied at every GC, while a single channel contends on one mutex across
// cores. utils.Pool spreads callers across 8 cache-line-isolated LIFO shards,
// survives GC, avoids interface boxing, and preserves the exact max cap.
var datagramBufPool *datagramBufPoolT
var datagramBufPoolOnce sync.Once
var datagramBufPoolReady atomic.Bool

// getDatagramBufPool lazily initializes the receive-side datagram buffer pool
// on first use instead of at package init, so processes that never receive a
// QUIC datagram do not pay the pool's pre-warm cost.
func getDatagramBufPool() *datagramBufPoolT {
	datagramBufPoolOnce.Do(func() {
		datagramBufPool = newDatagramBufPool()
		datagramBufPoolReady.Store(true)
	})
	return datagramBufPool
}

type datagramBufPoolT struct {
	pool *utils.Pool[[]byte]

	gets   atomic.Uint64
	puts   atomic.Uint64
	hits   atomic.Uint64
	allocs atomic.Uint64
}

func newDatagramBufPool() *datagramBufPoolT {
	p := &datagramBufPoolT{
		pool: utils.NewPool(func() []byte {
			return make([]byte, 0, protocol.MaxPacketBufferSize)
		}, maxDatagramBufPoolLen),
	}
	// warm the pool so the first bursts don't all allocate
	for i := 0; i < maxDatagramBufPoolLen/4; i++ {
		p.pool.Put(make([]byte, 0, protocol.MaxPacketBufferSize))
	}
	return p
}

func (p *datagramBufPoolT) Get() []byte {
	p.gets.Add(1)
	buf, hit := p.pool.GetWithHit()
	if hit {
		p.hits.Add(1)
	} else {
		p.allocs.Add(1)
	}
	return buf[:0]
}

func (p *datagramBufPoolT) Put(b []byte) {
	if cap(b) != protocol.MaxPacketBufferSize {
		// Not one of ours (oversized datagram or caller buffer): let GC
		// reclaim it instead of pinning a large allocation in the pool.
		return
	}
	p.puts.Add(1)
	p.pool.Put(b[:0])
}

func (p *datagramBufPoolT) clear() {
	p.pool.Clear()
}

func (p *datagramBufPoolT) stats() PoolStats {
	return PoolStats{
		Gets:      p.gets.Load(),
		Puts:      p.puts.Load(),
		RingHit:   p.hits.Load(),
		Alloc:     p.allocs.Load(),
		Occupancy: p.pool.Len(),
		Max:       maxDatagramBufPoolLen,
		ByteSize:  protocol.MaxPacketBufferSize,
	}
}

// DatagramBufferPoolStats returns a snapshot of the package-level QUIC
// DATAGRAM receive buffer pool. The pool is lazily initialized, so an unused
// process reports zero occupancy with the pool's configured limit and buffer
// size instead of forcing initialization.
func DatagramBufferPoolStats() PoolStats {
	if !datagramBufPoolReady.Load() {
		return PoolStats{
			Max:      maxDatagramBufPoolLen,
			ByteSize: protocol.MaxPacketBufferSize,
		}
	}
	return datagramBufPool.stats()
}

type datagramQueue struct {
	sendMx       sync.Mutex
	sendQueue    ringbuffer.RingBuffer[*wire.DatagramFrame]
	sendLen      atomic.Int32 // fast-path mirror of sendQueue.Len() for lock-free Peek()
	sendWaiters  atomic.Int32 // number of Add goroutines blocked on sent
	sent         chan struct{} // used to notify Add that a datagram was dequeued
	rejected0RTT bool          // set on 0-RTT rejection until NextConnection calls UseResetMaps

	rcvMx      sync.Mutex
	rcvQueue   ringbuffer.RingBuffer[[]byte]
	rcvWaiters atomic.Int32 // number of Receive goroutines blocked on rcvd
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

// Add queues a new DATAGRAM frame for sending.
// The send queue starts at initDatagramSendQueueLen entries and grows once
// to maxDatagramSendQueueLen on first overflow. Once the maximum is reached,
// Add blocks until space is available or datagramSendQueueFullTimeout elapses,
// whichever comes first. The timeout is a wall-clock deadline from the first
// blocked wait: a trickle of Pop/sent notifications must not reset it, or a
// chronically full queue would park the sender indefinitely.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	h.sendMx.Lock()

	// Absolute deadline from the first blocked wait; the timer is created
	// once and never reset, so dequeue notifications cannot extend the
	// wait. Stopped in defer on the way out.
	var deadline time.Time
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
			wire.PutDatagramFrame(f)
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
			wire.PutDatagramFrame(f)
			return Err0RTTRejected
		}
		if h.sendQueue.Cap() == 0 {
			h.sendQueue.Init(initDatagramSendQueueLen)
		}
		if h.sendQueue.Len() < h.sendQueue.Cap() {
			h.sendQueue.PushBack(f)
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

		if deadline.IsZero() {
			deadline = time.Now().Add(datagramSendQueueFullTimeout)
			timer = time.NewTimer(time.Until(deadline))
		}

		select {
		case <-h.closed:
			h.sendWaiters.Add(-1)
			// Connection closed while blocked on a full queue; the frame was
			// never packed, so nothing references it: return it to the pool.
			wire.PutDatagramFrame(f)
			return h.closeErr
		case <-h.sent:
			h.sendWaiters.Add(-1)
		case <-timer.C:
			h.sendWaiters.Add(-1)
			// Queue stayed full with nothing dequeued for the whole timeout:
			// the transport is stalled, not merely backpressured. Drop this
			// datagram and surface a bounded error instead of parking forever.
			// The frame was never packed: return it to the pool.
			wire.PutDatagramFrame(f)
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
func (h *datagramQueue) PeekNextLen(v protocol.Version) protocol.ByteCount {
	if h.sendLen.Load() == 0 {
		return 0
	}
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return 0
	}
	return h.sendQueue.PeekFront().Length(v)
}

// Peek gets the next DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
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

// HandleDatagramFrame handles a received DATAGRAM frame.
// The receive queue starts at initDatagramRcvQueueLen entries and grows once
// to maxDatagramRcvQueueLen on first overflow. Once the maximum is reached,
// incoming datagrams are silently dropped.
// HandleDatagramFrame does not retain f or f.Data; callers (such as FrameParser)
// may reuse f immediately after it returns.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	payloadLen := len(f.Data)
	buf := getDatagramBufPool().Get()
	if cap(buf) < payloadLen {
		getDatagramBufPool().Put(buf)
		buf = make([]byte, payloadLen)
	} else {
		buf = buf[:payloadLen]
	}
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
		queued = true
		notify = h.rcvWaiters.Load() > 0
	} else if h.rcvQueue.Cap() < maxDatagramRcvQueueLen {
		// Queue at current capacity — one-time expansion.
		h.rcvQueue.GrowTo(maxDatagramRcvQueueLen)
		h.rcvQueue.PushBack(buf)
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
		getDatagramBufPool().Put(buf)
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
	if cap(data) != protocol.MaxPacketBufferSize {
		// Buffer was not taken from the pool (oversized datagram or a
		// caller-supplied buffer); let GC reclaim it.
		return
	}
	getDatagramBufPool().Put(data)
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	for {
		h.rcvMx.Lock()
		if !h.rcvQueue.Empty() {
			data := h.rcvQueue.PopFront()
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
		wire.PutDatagramFrame(h.sendQueue.PopFront())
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
		wire.PutDatagramFrame(h.sendQueue.PopFront())
	}
	h.sendLen.Store(0)
	h.sendMx.Unlock()
	h.rcvMx.Lock()
	for !h.rcvQueue.Empty() {
		getDatagramBufPool().Put(h.rcvQueue.PopFront())
	}
	h.rcvMx.Unlock()
}
