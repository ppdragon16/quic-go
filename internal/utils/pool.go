package utils

import (
	"sync"
	"sync/atomic"
	"unsafe"
)

const poolShards = 8

type poolShard[T any] struct {
	mu     sync.Mutex
	buf    []T
	max    int
	minLen int
	count  atomic.Int32
	_      [64 - (8+24+8+8+4)%64]byte // pad to 64B cache line to avoid false sharing
}

// Pool is a bounded, GC-surviving LIFO pool of values.
//
// It exists because sync.Pool is emptied at every GC and, under bursty Put
// traffic, its internal chain allocates new blocks
// (sync.(*poolChain).pushHead was ~24MB in a relay heap profile, the bulk of
// it from the frame and packet pools). This pool survives the GC, is typed so
// Get/Put do not box the value into an interface, and is bounded so a burst
// cannot pin unbounded memory. It grows lazily; periodic calls to Trim reclaim
// idle entries that went untouched since the previous Trim while preserving
// the active working set plus a small warm floor.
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
	shards       []poolShard[T]
	shardMask    uintptr
	warmPerShard int
	newFn        func() T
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
	warm := base / 8
	if warm < 1 {
		warm = 1
	} else if warm > 16 {
		warm = 16
	}
	return &Pool[T]{
		shards:       shards,
		shardMask:    uintptr(n - 1),
		warmPerShard: warm,
		newFn:        newFn,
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
	nShards := len(p.shards)
	start := shardHint(p.shardMask)
	for off := 0; off < nShards; off++ {
		s := &p.shards[(start+off)&int(p.shardMask)]
		if s.count.Load() == 0 {
			continue
		}
		s.mu.Lock()
		if n := len(s.buf); n > 0 {
			v := s.buf[n-1]
			var zero T
			s.buf[n-1] = zero // do not keep a ghost reference in the backing array
			s.buf = s.buf[:n-1]
			if len(s.buf) < s.minLen {
				s.minLen = len(s.buf)
			}
			s.count.Store(int32(n - 1))
			s.mu.Unlock()
			return v
		}
		s.mu.Unlock()
	}
	return p.newFn()
}

// Put returns a value to the pool. Values beyond the bound are dropped and
// left to the GC.
func (p *Pool[T]) Put(v T) {
	nShards := len(p.shards)
	start := shardHint(p.shardMask)
	for off := 0; off < nShards; off++ {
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

// PutBatch returns a slice of values to the pool, acquiring each shard mutex
// at most once while filling it. Values beyond the pool bound are dropped.
func (p *Pool[T]) PutBatch(vs []T) {
	if len(vs) == 0 {
		return
	}
	nShards := len(p.shards)
	start := shardHint(p.shardMask)
	idx := 0
	for off := 0; off < nShards && idx < len(vs); off++ {
		s := &p.shards[(start+off)&int(p.shardMask)]
		if int(s.count.Load()) >= s.max {
			continue
		}
		s.mu.Lock()
		space := s.max - len(s.buf)
		if space > 0 {
			n := min(space, len(vs)-idx)
			s.buf = append(s.buf, vs[idx:idx+n]...)
			s.count.Store(int32(len(s.buf)))
			idx += n
		}
		s.mu.Unlock()
	}
}

// Trim drops values that sat untouched at the bottom of each shard's LIFO
// stack since the previous Trim call, keeping the active working set plus a
// warm floor (warmPerShard) and shrinking oversized backing slices. Returns the
// total number of trimmed values.
func (p *Pool[T]) Trim() int {
	trimmed := 0
	warm := p.warmPerShard
	for i := range p.shards {
		s := &p.shards[i]
		s.mu.Lock()
		n := len(s.buf)
		unused := min(s.minLen, n)
		keep := min(n, (n-unused)+warm)
		if keep < n {
			if keep == 0 {
				s.buf = nil
			} else {
				newBuf := make([]T, keep)
				copy(newBuf, s.buf[n-keep:])
				s.buf = newBuf
			}
			s.count.Store(int32(keep))
			trimmed += n - keep
			n = keep
		} else if n <= warm && cap(s.buf) > max(warm*2, 16) && s.minLen == n {
			if n == 0 {
				s.buf = nil
			} else {
				newBuf := make([]T, n)
				copy(newBuf, s.buf)
				s.buf = newBuf
			}
		}
		s.minLen = n
		s.mu.Unlock()
	}
	return trimmed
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
