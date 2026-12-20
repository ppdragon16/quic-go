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
	sendDatagram func([]byte) error
	release      func([]byte)

	hasData chan struct{}
	queue   ringbuffer.RingBuffer[[]byte]

	mx         sync.Mutex
	closed     bool
	sendErr    atomic.Pointer[error]
	receiveErr error
}

func newDatagrammer(sendDatagram func([]byte) error, release ...func([]byte)) *datagrammer {
	rel := func([]byte) {}
	if len(release) > 0 && release[0] != nil {
		rel = release[0]
	}
	return &datagrammer{
		sendDatagram: sendDatagram,
		release:      rel,
		hasData:      make(chan struct{}, 1),
	}
}

func (d *datagrammer) SetReceiveError(err error) {
	d.mx.Lock()
	defer d.mx.Unlock()

	d.receiveErr = err
	d.signalHasData()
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
	for _, b := range queued {
		d.release(b)
	}
}

func (d *datagrammer) signalHasData() {
	select {
	case d.hasData <- struct{}{}:
	default:
	}
}

// enqueue stores data for Receive. The caller hands over ownership of the
// buffer; enqueue reports whether it was accepted, and a rejected datagram
// must be released by the caller.
func (d *datagrammer) enqueue(data []byte) bool {
	d.mx.Lock()
	defer d.mx.Unlock()

	if d.closed || d.receiveErr != nil {
		return false
	}
	if d.queue.Cap() == 0 {
		d.queue.Init(streamDatagramQueueLen)
	}
	if d.queue.Len() >= streamDatagramQueueLen {
		return false
	}
	d.queue.PushBack(data)
	d.signalHasData()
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
	d.mx.Unlock()

	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-d.hasData:
	}
	goto start
}
