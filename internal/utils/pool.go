package utils

import (
	"sync"
	"sync/atomic"
	"unsafe"
)

const poolShards = 8

type poolShard[T any] struct {
	mu    sync.Mutex
	buf   []T
	max   int
	count atomic.Int32
	_     [64 - (8+24+8+4)%64]byte // pad to 64B cache line to avoid false sharing
}

// Pool is a bounded, GC-surviving LIFO pool of values.
//
// It exists because sync.Pool is emptied at every GC and, under bursty Put
// traffic, its internal chain allocates new blocks
// (sync.(*poolChain).pushHead was ~24MB in a relay heap profile, the bulk of
// it from the frame and packet pools). This pool survives the GC, is typed so
// Get/Put do not box the value into an interface, and is bounded so a burst
// cannot pin unbounded memory. It grows lazily and never shrinks.
//
// Pools with max >= 2*poolShards are sharded across poolShards cache-line
// isolated stacks to reduce multi-core mutex contention while preserving the
// exact total capacity bound.
//
// It is generic over the pooled value, so it serves both slices (T = []Frame)
// and single objects (T = *packet). Put must not receive the zero value: for
// pointer types that would hand a nil back to a caller, and the hot paths
// never have one to return.
type Pool[T any] struct {
	shards    []poolShard[T]
	shardMask uintptr
	newFn     func() T
}

// NewPool returns a pool that allocates with newFn and retains at most max
// values.
func NewPool[T any](newFn func() T, max int) *Pool[T] {
	n := 1
	if max >= poolShards*2 {
		n = poolShards
	}
	shards := make([]poolShard[T], n)
	base := max / n
	rem := max % n
	for i := range shards {
		shards[i].max = base
		if i < rem {
			shards[i].max++
		}
	}
	return &Pool[T]{
		shards:    shards,
		shardMask: uintptr(n - 1),
		newFn:     newFn,
	}
}

// shardHint returns a cheap, zero-allocation shard index derived from the
// caller's stack pointer so distinct goroutines naturally spread across shards
// without touching any shared atomic counter.
//
//go:nosplit
func shardHint(mask uintptr) int {
	if mask == 0 {
		return 0
	}
	var probe uintptr
	return int((uintptr(unsafe.Pointer(&probe)) >> 13) & mask)
}

// Get returns a pooled value, or a fresh one from newFn when empty.
func (p *Pool[T]) Get() T {
	v, _ := p.GetWithHit()
	return v
}

// GetWithHit is like Get, but also reports whether the value came from the
// pool. A false hit means newFn was called.
func (p *Pool[T]) GetWithHit() (T, bool) {
	nShards := len(p.shards)
	start := shardHint(p.shardMask)

	// Fast path: check home shard first for L1 cache locality.
	if s := &p.shards[start]; s.count.Load() > 0 {
		s.mu.Lock()
		if n := len(s.buf); n > 0 {
			v := s.buf[n-1]
			var zero T
			s.buf[n-1] = zero // do not keep a ghost reference in the backing array
			s.buf = s.buf[:n-1]
			s.count.Store(int32(n - 1))
			s.mu.Unlock()
			return v, true
		}
		s.mu.Unlock()
	}

	// Scan remaining shards that report non-empty count.
	for off := 1; off < nShards; off++ {
		s := &p.shards[(start+off)&int(p.shardMask)]
		if s.count.Load() == 0 {
			continue
		}
		s.mu.Lock()
		if n := len(s.buf); n > 0 {
			v := s.buf[n-1]
			var zero T
			s.buf[n-1] = zero
			s.buf = s.buf[:n-1]
			s.count.Store(int32(n - 1))
			s.mu.Unlock()
			return v, true
		}
		s.mu.Unlock()
	}

	return p.newFn(), false
}

// Put returns a value to the pool. Values beyond the bound are dropped and
// left to the GC.
func (p *Pool[T]) Put(v T) {
	nShards := len(p.shards)
	start := shardHint(p.shardMask)

	// Fast path: put into home shard if it has room.
	if s := &p.shards[start]; int(s.count.Load()) < s.max {
		s.mu.Lock()
		if len(s.buf) < s.max {
			s.buf = append(s.buf, v)
			s.count.Store(int32(len(s.buf)))
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
	}

	// Spill into any other shard that has room so the full max budget is usable.
	for off := 1; off < nShards; off++ {
		s := &p.shards[(start+off)&int(p.shardMask)]
		if int(s.count.Load()) >= s.max {
			continue
		}
		s.mu.Lock()
		if len(s.buf) < s.max {
			s.buf = append(s.buf, v)
			s.count.Store(int32(len(s.buf)))
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
	}
}

// Len reports how many values the pool currently retains (diagnostics/tests).
func (p *Pool[T]) Len() int {
	total := 0
	for i := range p.shards {
		s := &p.shards[i]
		s.mu.Lock()
		total += len(s.buf)
		s.mu.Unlock()
	}
	return total
}

// Clear drops all values currently held by the pool. Values that have been
// checked out with Get are unaffected; values returned later will be retained
// again subject to the pool's capacity.
func (p *Pool[T]) Clear() {
	for i := range p.shards {
		s := &p.shards[i]
		s.mu.Lock()
		for j := range s.buf {
			var zero T
			s.buf[j] = zero
		}
		s.buf = nil
		s.count.Store(0)
		s.mu.Unlock()
	}
}
