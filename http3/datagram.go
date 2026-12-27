package http3

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/quic-go/internal/utils/ringbuffer"
)

const maxQuarterStreamID = 1<<60 - 1

const streamDatagramQueueLen = 32

type datagrammer struct {
	// Production path: embedded connection + inline quarter-stream-ID prefix
	// avoids per-stream closure, prefix-slice, and channel allocations.
	conn         *connection
	prefixSender prefixDatagramSender
	prefixBuf    [8]byte
	prefixLen    uint8

	// Fallback callbacks used by unit tests (newDatagrammer).
	sendDatagram func([]byte) error
	release      func([]byte)

	hasData chan struct{} // lazily allocated when Receive blocks; guarded by mx
	queue   ringbuffer.RingBuffer[[]byte]

	mx         sync.Mutex
	waiters    atomic.Int32
	closed     bool
	sendErr    atomic.Pointer[error]
	receiveErr error
}

func newDatagrammer(sendDatagram func([]byte) error, release ...func([]byte)) *datagrammer {
	var rel func([]byte)
	if len(release) > 0 {
		rel = release[0]
	}
	return &datagrammer{
		sendDatagram: sendDatagram,
		release:      rel,
	}
}

func (d *datagrammer) SetReceiveError(err error) {
	d.mx.Lock()
	if d.receiveErr == nil {
		d.receiveErr = err
	}
	ch := d.hasData
	notify := ch != nil && d.waiters.Load() > 0
	d.mx.Unlock()
	if notify {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (d *datagrammer) SetSendError(err error) {
	if err == nil {
		d.sendErr.Store(nil)
		return
	}
	d.sendErr.Store(&err)
}

func (d *datagrammer) Send(b []byte) error {
	if errPtr := d.sendErr.Load(); errPtr != nil {
		return *errPtr
	}
	if d.prefixSender != nil {
		return d.prefixSender.SendDatagramWithPrefix(d.prefixBuf[:d.prefixLen], b)
	}
	if d.conn != nil {
		return d.conn.sendDatagramWithPrefix(d.prefixBuf[:d.prefixLen], b)
	}
	return d.sendDatagram(b)
}

// releaseQueued returns datagrams that were received but never consumed.
// Called when the stream is cleared: Receive can no longer be called, and the
// pool buffers would otherwise wait for the GC.
func (d *datagrammer) releaseQueued() {
	d.mx.Lock()
	d.closed = true
	var queued [][]byte
	if !d.queue.Empty() {
		queued = make([][]byte, 0, d.queue.Len())
		for !d.queue.Empty() {
			queued = append(queued, d.queue.PopFront())
		}
	}
	d.mx.Unlock()
	if d.conn != nil {
		for _, b := range queued {
			d.conn.ReleaseDatagram(b)
		}
	} else if d.release != nil {
		for _, b := range queued {
			d.release(b)
		}
	}
}

// enqueue stores data for Receive. The caller hands over ownership of the
// buffer; enqueue reports whether it was accepted, and a rejected datagram
// must be released by the caller.
func (d *datagrammer) enqueue(data []byte) bool {
	d.mx.Lock()
	if d.closed || d.receiveErr != nil {
		d.mx.Unlock()
		return false
	}
	if d.queue.Cap() == 0 {
		d.queue.Init(streamDatagramQueueLen)
	}
	if d.queue.Len() >= streamDatagramQueueLen {
		d.mx.Unlock()
		return false
	}
	d.queue.PushBack(data)
	ch := d.hasData
	notify := ch != nil && d.waiters.Load() > 0
	d.mx.Unlock()
	if notify {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return true
}

func (d *datagrammer) Receive(ctx context.Context) ([]byte, error) {
start:
	d.mx.Lock()
	if !d.queue.Empty() {
		data := d.queue.PopFront()
		d.mx.Unlock()
		return data, nil
	}
	if receiveErr := d.receiveErr; receiveErr != nil {
		d.mx.Unlock()
		return nil, receiveErr
	}
	if d.hasData == nil {
		d.hasData = make(chan struct{}, 1)
	}
	ch := d.hasData
	d.waiters.Add(1)
	d.mx.Unlock()

	select {
	case <-ctx.Done():
		d.waiters.Add(-1)
		return nil, context.Cause(ctx)
	case <-ch:
		d.waiters.Add(-1)
	}
	goto start
}
