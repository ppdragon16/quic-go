package quic

import (
	"context"
	"sync"
	"testing"

	"github.com/daeuniverse/quic-go/internal/wire"
	quicpool "github.com/daeuniverse/quic-go/pool"
)

// benchHookPool is a size-bucketed free list used as a hook stand-in.
type benchHookPool struct {
	mu   sync.Mutex
	free [][]byte
}

func (p *benchHookPool) get(size int) []byte {
	p.mu.Lock()
	n := len(p.free)
	if n == 0 {
		p.mu.Unlock()
		return make([]byte, size)
	}
	b := p.free[n-1]
	p.free[n-1] = nil
	p.free = p.free[:n-1]
	p.mu.Unlock()
	return b[:size]
}

func (p *benchHookPool) put(b []byte) {
	p.mu.Lock()
	p.free = append(p.free, b[:cap(b)])
	p.mu.Unlock()
}

// installDatagramHookStandIn points the injected buffer hooks at a free-list
// stand-in, so the DATAGRAM receive benches exercise a pooled path without the
// dae module. The real class pool numbers are measured by the bench_pool-tagged
// benchmarks in packet_buffer_bench_test.go.
func installDatagramHookStandIn(b *testing.B) {
	b.Helper()
	prevGet, prevPut := quicpool.GetBuffer, quicpool.PutBuffer
	var pools sync.Map // cap -> *benchHookPool
	poolFor := func(capacity int) *benchHookPool {
		if p, ok := pools.Load(capacity); ok {
			return p.(*benchHookPool)
		}
		p, _ := pools.LoadOrStore(capacity, &benchHookPool{})
		return p.(*benchHookPool)
	}
	quicpool.GetBuffer = func(size int) []byte { return poolFor(size).get(size) }
	quicpool.PutBuffer = func(buf []byte) {
		if buf != nil {
			poolFor(cap(buf)).put(buf)
		}
	}
	b.Cleanup(func() { quicpool.GetBuffer, quicpool.PutBuffer = prevGet, prevPut })
}

// BenchmarkDatagramReceivePooled measures the receive path through the
// injected pool: HandleDatagramFrame (GetBuffer) -> Receive -> ReleaseDatagram
// (PutBuffer). This is the steady-state UDP relay loop for hy2/tuic/masque.
func BenchmarkDatagramReceivePooled(b *testing.B) {
	installDatagramHookStandIn(b)
	q := newDatagramQueue(nil, nil)
	f := &wire.DatagramFrame{Data: make([]byte, 1200)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q.HandleDatagramFrame(f)
		data, err := q.Receive(context.Background())
		if err != nil {
			b.Fatal(err)
		}
		q.ReleaseDatagram(data)
	}
}

// BenchmarkDatagramReceiveLegacy simulates the pre-pool path: every datagram
// allocates a fresh buffer in HandleDatagramFrame (make) and never reuses it.
func BenchmarkDatagramReceiveLegacy(b *testing.B) {
	q := newDatagramQueue(nil, nil)
	f := &wire.DatagramFrame{Data: make([]byte, 1200)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Pre-pool behavior: allocate + copy per frame
		data := make([]byte, len(f.Data))
		copy(data, f.Data)
		q.rcvMx.Lock()
		q.rcvQueue.PushBack(data)
		q.rcvMx.Unlock()
		_, err := q.Receive(context.Background())
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkDatagramRoundTripPooled is the full pooled loop including the
// channel notification, closer to real line-rate behavior.
func BenchmarkDatagramRoundTripPooled(b *testing.B) {
	installDatagramHookStandIn(b)
	q := newDatagramQueue(nil, nil)
	f := &wire.DatagramFrame{Data: make([]byte, 1200)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q.HandleDatagramFrame(f)
		data, _ := q.Receive(context.Background())
		q.ReleaseDatagram(data)
	}
}
