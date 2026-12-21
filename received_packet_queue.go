package quic

import (
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/quic-go/internal/protocol"
)

const (
	initReceivedPacketsCap = 16
	maxReceivedPacketsCap  = protocol.MaxConnUnprocessedPackets
)

// receivedPacketQueue is a bounded, dynamically growing power-of-2 ring buffer
// of receivedPackets paired with a 1-buffered wakeup channel. It starts nil
// and allocates 16 slots (~1.8 KiB) on the first packet, growing up to
// MaxConnUnprocessedPackets (256 slots, ~28.7 KiB) only under burst.
type receivedPacketQueue struct {
	mu      sync.Mutex
	buf     []receivedPacket
	head    int
	count   int
	closed  bool
	lenAtom atomic.Int32
	notify  chan struct{}
}

func (q *receivedPacketQueue) init() {
	q.notify = make(chan struct{}, 1)
}

func (q *receivedPacketQueue) Len() int {
	return int(q.lenAtom.Load())
}

func (q *receivedPacketQueue) Chan() <-chan struct{} {
	return q.notify
}

func (q *receivedPacketQueue) Signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *receivedPacketQueue) Push(p receivedPacket) (pushed, closed bool) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return false, true
	}
	if q.count >= maxReceivedPacketsCap {
		q.mu.Unlock()
		return false, false
	}
	if q.count == len(q.buf) {
		newCap := initReceivedPacketsCap
		if len(q.buf) > 0 {
			newCap = min(len(q.buf)*2, maxReceivedPacketsCap)
		}
		newBuf := make([]receivedPacket, newCap)
		if q.count > 0 {
			firstPart := len(q.buf) - q.head
			copy(newBuf, q.buf[q.head:])
			copy(newBuf[firstPart:], q.buf[:q.head])
		}
		q.buf = newBuf
		q.head = 0
	}
	q.buf[(q.head+q.count)&(len(q.buf)-1)] = p
	q.count++
	wasEmpty := q.count == 1
	q.lenAtom.Store(int32(q.count))
	q.mu.Unlock()
	if wasEmpty {
		q.Signal()
	}
	return true, false
}

// PushBatch enqueues as many packets from pkts as fit in the queue under a
// single lock acquisition and wakes the consumer once if the queue transitioned
// from empty to non-empty. Any overflow packets beyond maxReceivedPacketsCap
// have their buffers released via Decrement/MaybeRelease. Returns the number
// of packets enqueued and whether the queue was already closed.
func (q *receivedPacketQueue) PushBatch(pkts []receivedPacket) (pushed int, closed bool) {
	if len(pkts) == 0 {
		return 0, false
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		for i := range pkts {
			if b := pkts[i].buffer; b != nil {
				b.Decrement()
				b.MaybeRelease()
			}
		}
		return 0, true
	}
	avail := maxReceivedPacketsCap - q.count
	n := min(len(pkts), avail)
	wasEmpty := false
	if n > 0 {
		if q.count+n > len(q.buf) {
			newCap := len(q.buf)
			if newCap == 0 {
				newCap = initReceivedPacketsCap
			}
			for newCap < q.count+n {
				newCap *= 2
			}
			if newCap > maxReceivedPacketsCap {
				newCap = maxReceivedPacketsCap
			}
			newBuf := make([]receivedPacket, newCap)
			if q.count > 0 {
				firstPart := len(q.buf) - q.head
				if firstPart >= q.count {
					copy(newBuf, q.buf[q.head:q.head+q.count])
				} else {
					copy(newBuf, q.buf[q.head:])
					copy(newBuf[firstPart:], q.buf[:q.count-firstPart])
				}
			}
			q.buf = newBuf
			q.head = 0
		}
		wasEmpty = q.count == 0
		mask := len(q.buf) - 1
		tail := (q.head + q.count) & mask
		first := min(n, len(q.buf)-tail)
		copy(q.buf[tail:tail+first], pkts[:first])
		if rem := n - first; rem > 0 {
			copy(q.buf[:rem], pkts[first:n])
		}
		q.count += n
		q.lenAtom.Store(int32(q.count))
	}
	q.mu.Unlock()
	if wasEmpty {
		q.Signal()
	}
	for i := n; i < len(pkts); i++ {
		if b := pkts[i].buffer; b != nil {
			b.Decrement()
			b.MaybeRelease()
		}
	}
	return n, false
}

func (q *receivedPacketQueue) Pop() (receivedPacket, bool) {
	q.mu.Lock()
	if q.count == 0 {
		q.mu.Unlock()
		return receivedPacket{}, false
	}
	p := q.buf[q.head]
	q.buf[q.head] = receivedPacket{}
	q.head = (q.head + 1) & (len(q.buf) - 1)
	q.count--
	q.lenAtom.Store(int32(q.count))
	q.mu.Unlock()
	return p, true
}

// PopBatch pops up to len(dst) packets into dst in a single lock acquisition
// and returns the number of packets popped.
func (q *receivedPacketQueue) PopBatch(dst []receivedPacket) int {
	if len(dst) == 0 {
		return 0
	}
	q.mu.Lock()
	n := min(q.count, len(dst))
	if n == 0 {
		q.mu.Unlock()
		return 0
	}
	mask := len(q.buf) - 1
	first := min(n, len(q.buf)-q.head)
	copy(dst[:first], q.buf[q.head:q.head+first])
	clear(q.buf[q.head : q.head+first])
	if rem := n - first; rem > 0 {
		copy(dst[first:n], q.buf[:rem])
		clear(q.buf[:rem])
	}
	q.head = (q.head + n) & mask
	q.count -= n
	q.lenAtom.Store(int32(q.count))
	q.mu.Unlock()
	return n
}

func (q *receivedPacketQueue) Drain(release func(receivedPacket)) {
	q.mu.Lock()
	q.closed = true
	for q.count > 0 {
		p := q.buf[q.head]
		q.buf[q.head] = receivedPacket{}
		q.head = (q.head + 1) & (len(q.buf) - 1)
		q.count--
		release(p)
	}
	q.lenAtom.Store(0)
	q.buf = nil
	q.head = 0
	q.mu.Unlock()
}
