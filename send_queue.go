package quic

import (
	"sync/atomic"

	"github.com/daeuniverse/quic-go/internal/protocol"
)

type sender interface {
	Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN)
	Run() error
	WouldBlock() bool
	Available() <-chan struct{}
	Close()
}

type queueEntry struct {
	buf     *packetBuffer
	gsoSize uint16
	ecn     protocol.ECN
}

type batchSendConn interface {
	canWriteBatch() bool
	WriteBatch(entries []queueEntry) error
}

type sendQueue struct {
	queue       chan queueEntry
	closeCalled chan struct{} // closed when Close() is called
	runStopped  chan struct{} // closed when the run loop returns
	stopped     atomic.Bool   // fast-path mirror of runStopped to avoid per-packet selects
	waiting     atomic.Bool   // set when caller awaits Available()
	available   chan struct{}
	conn        sendConn
	batchConn   batchSendConn
}

var _ sender = &sendQueue{}

const sendQueueCapacity = 8

func newSendQueue(conn sendConn) sender {
	var bc batchSendConn
	if b, ok := conn.(batchSendConn); ok && b.canWriteBatch() {
		bc = b
	}
	return &sendQueue{
		conn:        conn,
		batchConn:   bc,
		runStopped:  make(chan struct{}),
		closeCalled: make(chan struct{}),
		available:   make(chan struct{}, 1),
		queue:       make(chan queueEntry, sendQueueCapacity),
	}
}

// Send sends out a packet. It's guaranteed to not block.
// Callers need to make sure that there's actually space in the send queue by calling WouldBlock.
// Otherwise Send will panic.
func (h *sendQueue) Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN) {
	if h.stopped.Load() {
		p.Release()
		return
	}
	select {
	case h.queue <- queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn}:
		// clear available channel if we've reached capacity
		if len(h.queue) == sendQueueCapacity {
			select {
			case <-h.available:
			default:
			}
		}
		// If Run exited concurrently while we queued p, drain so p is not stranded.
		if h.stopped.Load() {
			for {
				select {
				case queued := <-h.queue:
					queued.buf.Release()
				default:
					return
				}
			}
		}
	default:
		if h.stopped.Load() {
			p.Release()
			return
		}
		panic("sendQueue.Send would have blocked")
	}
}

func (h *sendQueue) WouldBlock() bool {
	return len(h.queue) == sendQueueCapacity
}

func (h *sendQueue) Available() <-chan struct{} {
	h.waiting.Swap(true)
	if len(h.queue) < sendQueueCapacity {
		select {
		case h.available <- struct{}{}:
		default:
		}
	}
	return h.available
}

func (h *sendQueue) Run() error {
	defer func() {
		h.stopped.Store(true)
		close(h.runStopped)
	}()
	var shouldClose bool
	var batch [sendQueueCapacity]queueEntry
	for {
		if shouldClose && len(h.queue) == 0 {
			return nil
		}
		select {
		case <-h.closeCalled:
			h.closeCalled = nil // prevent this case from being selected again
			// make sure that all queued packets are actually sent out
			shouldClose = true
		case e := <-h.queue:
			batch[0] = e
			n := 1
			if h.batchConn != nil {
			drainLoop:
				for n < sendQueueCapacity {
					select {
					case next := <-h.queue:
						batch[n] = next
						n++
					default:
						break drainLoop
					}
				}
			}
			var err error
			if n == 1 {
				err = h.conn.Write(batch[0].buf.Data, batch[0].gsoSize, batch[0].ecn)
				// This additional check enables:
				// 1. Checking for "datagram too large" message from the kernel, as such,
				// 2. Path MTU discovery, and
				// 3. Eventual detection of loss PingFrame.
				if err != nil && isSendMsgSizeErr(err) {
					err = nil
				}
			} else {
				err = h.batchConn.WriteBatch(batch[:n])
			}
			if err != nil {
				// Mark stopped BEFORE draining so any concurrent Send either
				// sees stopped=true (and drains) or enqueues before our drain.
				h.stopped.Store(true)
				// Unrecoverable write error: release these buffers and the
				// remaining queued buffers before stopping, otherwise they
				// would be leaked (never sent and never released).
				var toRelease [sendQueueCapacity]*packetBuffer
				for i := 0; i < n; i++ {
					toRelease[i] = batch[i].buf
					batch[i] = queueEntry{}
				}
				releasePacketBuffers(toRelease[:n])
				for {
					select {
					case queued := <-h.queue:
						queued.buf.Release()
					default:
						return err
					}
				}
			}
			if n == 1 {
				batch[0].buf.Release()
				batch[0] = queueEntry{}
			} else {
				var toRelease [sendQueueCapacity]*packetBuffer
				for i := 0; i < n; i++ {
					toRelease[i] = batch[i].buf
					batch[i] = queueEntry{}
				}
				releasePacketBuffers(toRelease[:n])
			}
			if h.waiting.Load() && h.waiting.Swap(false) {
				select {
				case h.available <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (h *sendQueue) Close() {
	close(h.closeCalled)
	// wait until the run loop returned
	<-h.runStopped
}
