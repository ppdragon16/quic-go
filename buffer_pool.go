package quic

import (
	"math"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
)

type packetBuffer struct {
	Data []byte

	// refCount counts how many packets Data is used in.
	// It doesn't support concurrent use.
	// It is > 1 when used for coalesced packet.
	refCount int

	// udpAddr and ipBuf store the remote address inline inside the packetBuffer
	// so the RX path needs no separate addrPool, lock, or heap allocation per
	// packet. udpAddr.IP always aliases ipBuf[:len].
	udpAddr net.UDPAddr
	ipBuf   [net.IPv6len]byte
}

// setRemoteAddrFromPort populates the embedded udpAddr from addrPort without
// heap allocation and returns a pointer to it.
func (b *packetBuffer) setRemoteAddrFromPort(addrPort netip.AddrPort) *net.UDPAddr {
	a := addrPort.Addr()
	if a.Is4() {
		ip4 := a.As4()
		copy(b.ipBuf[:4], ip4[:])
		b.udpAddr.IP = b.ipBuf[:4]
	} else if a.Is6() {
		ip6 := a.As16()
		copy(b.ipBuf[:16], ip6[:])
		b.udpAddr.IP = b.ipBuf[:16]
	} else {
		b.udpAddr.IP = b.ipBuf[:0]
	}
	b.udpAddr.Port = int(addrPort.Port())
	b.udpAddr.Zone = a.Zone()
	return &b.udpAddr
}

// Split increases the refCount.
// It must be called when a packet buffer is used for more than one packet,
// e.g. when splitting coalesced packets.
func (b *packetBuffer) Split() {
	b.refCount++
}

// Decrement decrements the reference counter.
// It doesn't put the buffer back into the pool.
func (b *packetBuffer) Decrement() {
	b.refCount--
	if b.refCount < 0 {
		panic("negative packetBuffer refCount")
	}
}

// MaybeRelease puts the packet buffer back into the pool,
// if the reference counter already reached 0.
func (b *packetBuffer) MaybeRelease() {
	// only put the packetBuffer back if it's not used any more
	if b.refCount == 0 {
		b.putBack()
	}
}

// Release puts back the packet buffer into the pool.
// It should be called when processing is definitely finished.
func (b *packetBuffer) Release() {
	b.Decrement()
	if b.refCount != 0 {
		panic("packetBuffer refCount not zero")
	}
	b.putBack()
}

// Len returns the length of Data
func (b *packetBuffer) Len() protocol.ByteCount { return protocol.ByteCount(len(b.Data)) }
func (b *packetBuffer) Cap() protocol.ByteCount { return protocol.ByteCount(cap(b.Data)) }

func (b *packetBuffer) putBack() {
	b.udpAddr.Zone = ""
	if cap(b.Data) == protocol.MaxPacketBufferSize {
		getBufferPool().put(b)
		return
	}
	if cap(b.Data) == protocol.MaxLargePacketBufferSize {
		getLargeBufferPool().put(b)
		return
	}
	panic("putPacketBuffer called with packet of wrong size!")
}

// bufferPool and largeBufferPool retain packet buffers of the normal and
// GSO-sized capacities, respectively. They are GC-surviving (see ringPool) so
// a GC pass does not evict the working set of receive/send buffers and force
// fresh allocations.
var bufferPool, largeBufferPool *ringPool[*packetBuffer]
var poolInitOnce sync.Once
var packetBufferPoolsReady atomic.Bool

// poolCoarseTick is a monotonic 1-second tick incremented by the background
// sweeper goroutine. Using a coarse tick avoids a time.Now() syscall on every
// packetBuffer.put and keeps ringEntry pointer-free (no *time.Location).
var poolCoarseTick atomic.Uint64

// getBufferPool / getLargeBufferPool lazily initialize the GC-surviving pools
// on first use instead of at package init. dae_ppdn is shared by users who may
// not use QUIC at all; deferring the ring allocation keeps their idle
// footprint near zero.
func getBufferPool() *ringPool[*packetBuffer] {
	poolInitOnce.Do(initPools)
	return bufferPool
}
func getLargeBufferPool() *ringPool[*packetBuffer] {
	poolInitOnce.Do(initPools)
	return largeBufferPool
}

func getPacketBuffer() *packetBuffer {
	buf := getBufferPool().get()
	buf.refCount = 1
	buf.Data = buf.Data[:0]
	return buf
}

// getPacketBuffers fills dst with freshly-initialized packetBuffers using
// batched shard pops to amortize mutex and atomic overhead across RX batches.
func getPacketBuffers(dst []*packetBuffer) {
	if len(dst) == 0 {
		return
	}
	getBufferPool().getBatch(dst)
	for _, buf := range dst {
		buf.refCount = 1
		buf.Data = buf.Data[:0]
	}
}

// releasePacketBuffers decrements and releases a batch of packetBuffers back
// to their respective pools, batching both normal and GSO large buffers into
// single shard lock acquisitions.
func releasePacketBuffers(src []*packetBuffer) {
	if len(src) == 0 {
		return
	}
	for _, b := range src {
		b.Decrement()
		if b.refCount != 0 {
			panic("packetBuffer refCount not zero")
		}
	}
	putBackPacketBuffers(src)
}

// putBackPacketBuffers returns a batch of already-zero-refCount packetBuffers
// to their respective pools using batched shard puts.
func putBackPacketBuffers(src []*packetBuffer) {
	if len(src) == 0 {
		return
	}
	var normal [32]*packetBuffer
	var large [sendQueueCapacity]*packetBuffer
	nNormal, nLarge := 0, 0
	for _, b := range src {
		b.udpAddr.Zone = ""
		switch cap(b.Data) {
		case protocol.MaxPacketBufferSize:
			if nNormal < len(normal) {
				normal[nNormal] = b
				nNormal++
			} else {
				getBufferPool().putBatch(normal[:nNormal])
				nNormal = 1
				normal[0] = b
			}
		case protocol.MaxLargePacketBufferSize:
			if nLarge < len(large) {
				large[nLarge] = b
				nLarge++
			} else {
				getLargeBufferPool().putBatch(large[:nLarge])
				nLarge = 1
				large[0] = b
			}
		default:
			panic("putPacketBuffer called with packet of wrong size!")
		}
	}
	if nNormal > 0 {
		getBufferPool().putBatch(normal[:nNormal])
	}
	if nLarge > 0 {
		getLargeBufferPool().putBatch(large[:nLarge])
	}
}

func getLargePacketBuffer() *packetBuffer {
	buf := getLargeBufferPool().get()
	buf.refCount = 1
	buf.Data = buf.Data[:0]
	return buf
}

const (
	// poolTTL is how long a released object may sit idle in a ring before a
	// background sweeper demotes it to the GC-cleared overflow pool, so an idle
	// process does not hold onto peak memory forever.
	poolTTL      = 3 * time.Minute
	poolTTLTicks = uint64(poolTTL / time.Second)

	// poolSweepBatch caps how many expired entries the sweeper demotes from one
	// ring shard per pass, so it never holds a shard lock long enough to stall
	// get/put. Leftover expired entries are drained on later passes.
	poolSweepBatch = 512

	// packetBufferBudgetDivisor converts usable process memory into the byte
	// budget for EACH packet-buffer ring (bufferPool + largeBufferPool = 2
	// rings total, so together they retain at most usableMem / 16 = 6.25%).
	// Clamped to [minPacketBufferByteBudget, maxPacketBufferByteBudget].
	packetBufferBudgetDivisor = 32
	minPacketBufferByteBudget = 1 << 20 // 1 MiB per ring (2 MiB combined floor)
	maxPacketBufferByteBudget = 8 << 20 // 8 MiB per ring (16 MiB combined ceiling)

	// ringPoolShards is the number of cache-line-isolated ring shards.
	ringPoolShards = 4
)

// ringEntry is a pooled object plus the coarse tick when it was returned to
// the pool (16 bytes on 64-bit, half the size of time.Time, and no *time.Location
// pointer for the GC to scan).
type ringEntry[T any] struct {
	v       T
	putTick uint64
}

type ringShard[T any] struct {
	mu      sync.Mutex
	buf     []ringEntry[T] // fixed size == cap == shardCapacity (a power of two)
	head    int            // index of the oldest entry
	n       int            // number of live entries
	mask    int
	nAtomic atomic.Int32 // shadow of n for lock-free empty/full hint

	// Pad mutex + ring fields away from counters to prevent false sharing.
	_ [64]byte

	gets    atomic.Uint64 // get() calls routed to this shard
	puts    atomic.Uint64 // put() calls routed to this shard
	ringHit atomic.Uint64 // served directly by the GC-surviving ring
	poolHit atomic.Uint64 // served by the GC-cleared sync.Pool overflow
	alloc   atomic.Uint64 // both missed: served by a fresh newFn allocation
	demoted atomic.Uint64 // ring entries evicted to the overflow

	_ [16]byte // pad to full cache line boundary
}

// ringPool is a sharded, bounded, GC-surviving LIFO ring of T with a
// GC-cleared sync.Pool overflow.
//
// Unlike a plain sync.Pool it is not cleared by the GC: the ring keeps the
// steady-state working set alive across GC cycles, avoiding the allocation
// spiral where every GC pass evicts the objects and the next users each
// re-allocate a fresh one. The ring is bounded (by capacity) and the sweeper
// evicts idle entries (in O(1) from the head) so a quiescent process
// eventually releases its peak memory.
//
// get pops the newest entry (LIFO) for cache locality and so a low-rate
// trickle only keeps the few most-recent objects warm: with LIFO the deeper
// (oldest) entries age out untouched and are reclaimed by the sweeper.
type ringPool[T any] struct {
	newFn     func() T
	spool     atomic.Pointer[sync.Pool] // GC-cleared overflow: ring misses / evictions
	shards    []ringShard[T]
	shardMask uintptr
	byteSize  int
}

// spoolPool returns the current overflow pool. The pointer is initialized in
// newRingPool and only swapped for another non-nil *sync.Pool in clear().
func (p *ringPool[T]) spoolPool() *sync.Pool {
	return p.spool.Load()
}

// newRingPool creates a pool with a total ring capacity (must be a power of
// two) split across cache-line-isolated shards and an approximate per-object
// byte size.
func newRingPool[T any](newFn func() T, capacity, byteSize int) *ringPool[T] {
	nShards := 1
	if capacity >= ringPoolShards*4 {
		nShards = ringPoolShards
	}
	shardCap := capacity / nShards
	shards := make([]ringShard[T], nShards)
	for i := range shards {
		shards[i].buf = make([]ringEntry[T], shardCap)
		shards[i].mask = shardCap - 1
	}
	p := &ringPool[T]{
		newFn:     newFn,
		shards:    shards,
		shardMask: uintptr(nShards - 1),
		byteSize:  byteSize,
	}
	p.spool.Store(&sync.Pool{})
	return p
}

//go:nosplit
func (p *ringPool[T]) pickShard() int {
	if p.shardMask == 0 {
		return 0
	}
	var probe uintptr
	return int((uintptr(unsafe.Pointer(&probe)) >> 13) & p.shardMask)
}

// get returns an object from the ring, the overflow pool, or a fresh allocation.
func (p *ringPool[T]) get() T {
	homeIdx := p.pickShard()
	home := &p.shards[homeIdx]
	home.gets.Add(1)

	if v, ok := home.pop(); ok {
		home.ringHit.Add(1)
		return v
	}
	nShards := len(p.shards)
	for off := 1; off < nShards; off++ {
		s := &p.shards[(homeIdx+off)&int(p.shardMask)]
		if v, ok := s.pop(); ok {
			home.ringHit.Add(1)
			return v
		}
	}
	if v := p.spoolPool().Get(); v != nil {
		home.poolHit.Add(1)
		return v.(T)
	}
	home.alloc.Add(1)
	return p.newFn()
}

// pop removes and returns the newest (LIFO) object from the shard, or false if empty.
func (s *ringShard[T]) pop() (T, bool) {
	if s.nAtomic.Load() == 0 {
		var zero T
		return zero, false
	}
	s.mu.Lock()
	if s.n == 0 {
		s.mu.Unlock()
		var zero T
		return zero, false
	}
	idx := (s.head + s.n - 1) & s.mask
	e := s.buf[idx]
	s.buf[idx] = ringEntry[T]{}
	s.n--
	s.nAtomic.Store(int32(s.n))
	s.mu.Unlock()
	return e.v, true
}

// popBatch pops up to len(dst) newest (LIFO) objects under one shard lock.
func (s *ringShard[T]) popBatch(dst []T) int {
	if len(dst) == 0 || s.nAtomic.Load() == 0 {
		return 0
	}
	s.mu.Lock()
	avail := s.n
	if avail == 0 {
		s.mu.Unlock()
		return 0
	}
	take := min(len(dst), avail)
	for i := 0; i < take; i++ {
		idx := (s.head + s.n - 1) & s.mask
		dst[i] = s.buf[idx].v
		s.buf[idx] = ringEntry[T]{}
		s.n--
	}
	s.nAtomic.Store(int32(s.n))
	s.mu.Unlock()
	return take
}

// getBatch fills dst from ring shards, overflow sync.Pool, or fresh allocations.
func (p *ringPool[T]) getBatch(dst []T) {
	if len(dst) == 0 {
		return
	}
	homeIdx := p.pickShard()
	home := &p.shards[homeIdx]
	home.gets.Add(uint64(len(dst)))

	filled := home.popBatch(dst)
	if filled < len(dst) {
		nShards := len(p.shards)
		for off := 1; off < nShards && filled < len(dst); off++ {
			s := &p.shards[(homeIdx+off)&int(p.shardMask)]
			filled += s.popBatch(dst[filled:])
		}
	}
	if filled > 0 {
		home.ringHit.Add(uint64(filled))
	}
	if filled == len(dst) {
		return
	}
	spool := p.spoolPool()
	var poolHits, allocs uint64
	for i := filled; i < len(dst); i++ {
		if v := spool.Get(); v != nil {
			dst[i] = v.(T)
			poolHits++
		} else {
			dst[i] = p.newFn()
			allocs++
		}
	}
	if poolHits > 0 {
		home.poolHit.Add(poolHits)
	}
	if allocs > 0 {
		home.alloc.Add(allocs)
	}
}

func (s *ringShard[T]) tryPutBatch(src []T, nowTick uint64) int {
	if len(src) == 0 {
		return 0
	}
	s.mu.Lock()
	space := len(s.buf) - s.n
	if space <= 0 {
		s.mu.Unlock()
		return 0
	}
	take := min(len(src), space)
	for i := 0; i < take; i++ {
		s.buf[(s.head+s.n)&s.mask] = ringEntry[T]{v: src[i], putTick: nowTick}
		s.n++
	}
	s.nAtomic.Store(int32(s.n))
	s.mu.Unlock()
	return take
}

// putBatch returns all items in src to ring shards (or the overflow pool when full).
func (p *ringPool[T]) putBatch(src []T) {
	if len(src) == 0 {
		return
	}
	homeIdx := p.pickShard()
	home := &p.shards[homeIdx]
	home.puts.Add(uint64(len(src)))
	nowTick := poolCoarseTick.Load()

	pushed := 0
	if int(home.nAtomic.Load()) < len(home.buf) {
		pushed = home.tryPutBatch(src, nowTick)
		if pushed == len(src) {
			return
		}
	}
	nShards := len(p.shards)
	for off := 1; off < nShards && pushed < len(src); off++ {
		s := &p.shards[(homeIdx+off)&int(p.shardMask)]
		if int(s.nAtomic.Load()) < len(s.buf) {
			pushed += s.tryPutBatch(src[pushed:], nowTick)
		}
	}
	if pushed < len(src) {
		spool := p.spoolPool()
		for i := pushed; i < len(src); i++ {
			if !home.tryPut(src[i], nowTick, &p.spool) {
				// Home shard is full with a non-expired head; send all remaining
				// entries directly to the overflow pool without re-locking home.mu.
				for j := i; j < len(src); j++ {
					spool.Put(src[j])
				}
				return
			}
		}
	}
}

func (s *ringShard[T]) tryPut(v T, nowTick uint64, spool *atomic.Pointer[sync.Pool]) bool {
	s.mu.Lock()
	if s.n == len(s.buf) {
		// Ring full. Reuse the head slot only if its entry has already
		// expired — entries are inserted in time order so the head is the
		// oldest. The replaced object is demoted to the GC-cleared overflow,
		// same as the sweeper, so it stays reusable until GC.
		headTick := s.buf[s.head].putTick
		if nowTick > headTick && nowTick-headTick > poolTTLTicks {
			evicted := s.buf[s.head].v
			s.buf[s.head] = ringEntry[T]{v: v, putTick: nowTick}
			s.head = (s.head + 1) & s.mask
			s.mu.Unlock()
			spool.Load().Put(evicted)
			s.demoted.Add(1)
			return true
		}
		s.mu.Unlock()
		return false
	}
	s.buf[(s.head+s.n)&s.mask] = ringEntry[T]{v: v, putTick: nowTick}
	s.n++
	s.nAtomic.Store(int32(s.n))
	s.mu.Unlock()
	return true
}

// put returns v to the ring, or to the overflow pool if all ring shards are full.
func (p *ringPool[T]) put(v T) {
	homeIdx := p.pickShard()
	home := &p.shards[homeIdx]
	home.puts.Add(1)
	nowTick := poolCoarseTick.Load()

	if home.tryPut(v, nowTick, &p.spool) {
		return
	}
	nShards := len(p.shards)
	for off := 1; off < nShards; off++ {
		s := &p.shards[(homeIdx+off)&int(p.shardMask)]
		if int(s.nAtomic.Load()) < len(s.buf) && s.tryPut(v, nowTick, &p.spool) {
			return
		}
	}
	p.spoolPool().Put(v)
}

// sweep demotes entries that have sat idle for more than poolTTLTicks from each
// shard into the GC-cleared overflow pool.
func (p *ringPool[T]) sweep(nowTick uint64) {
	if nowTick <= poolTTLTicks {
		return
	}
	expiredBefore := nowTick - poolTTLTicks
	spool := p.spoolPool()
	for idx := range p.shards {
		s := &p.shards[idx]
		if s.nAtomic.Load() == 0 {
			continue
		}
		s.mu.Lock()
		var demoted uint64
		for i := 0; i < poolSweepBatch && s.n > 0 && s.buf[s.head].putTick < expiredBefore; i++ {
			spool.Put(s.buf[s.head].v)
			demoted++
			s.buf[s.head] = ringEntry[T]{}
			s.head = (s.head + 1) & s.mask
			s.n--
		}
		if demoted > 0 {
			s.nAtomic.Store(int32(s.n))
			s.demoted.Add(demoted)
		}
		s.mu.Unlock()
	}
}

// clear drops every idle object from the ring and swaps the overflow pool for
// an empty one. Checked-out objects are not affected. The new overflow pool is
// used immediately by subsequent gets/puts; the old one becomes unreachable
// and is reclaimed by the GC.
func (p *ringPool[T]) clear() {
	for idx := range p.shards {
		s := &p.shards[idx]
		s.mu.Lock()
		for i := range s.buf {
			s.buf[i] = ringEntry[T]{}
		}
		s.head = 0
		s.n = 0
		s.nAtomic.Store(0)
		s.mu.Unlock()
	}
	p.spool.Store(&sync.Pool{})
}

// PoolStats is a point-in-time snapshot of a ringPool's counters, mirroring
// the outbound/pool Stats shape so the two buffer pools can be compared with
// the same tooling.
type PoolStats struct {
	Gets      uint64 // get() calls
	Puts      uint64 // put() calls
	RingHit   uint64 // served directly by the GC-surviving ring
	PoolHit   uint64 // served by the GC-cleared sync.Pool overflow
	Alloc     uint64 // both missed: served by a fresh allocation
	Demoted   uint64 // ring entries evicted to the overflow pool
	Occupancy int    // live entries currently held by the ring
	Max       int    // ring capacity
	ByteSize  int    // approximate bytes retained per pooled object
}

// HitRate is the overall reuse efficiency: the fraction of get() calls served
// by a pooled object instead of a fresh allocation.
func (s PoolStats) HitRate() float64 {
	if s.Gets == 0 || s.Alloc >= s.Gets {
		return 0
	}
	return float64(s.Gets-s.Alloc) / float64(s.Gets)
}

// RingHitRate is the fraction of get() calls served by the GC-surviving ring
// specifically.
func (s PoolStats) RingHitRate() float64 {
	if s.Gets == 0 {
		return 0
	}
	return float64(s.RingHit) / float64(s.Gets)
}

// InFlight is the number of objects currently checked out: gotten but not yet
// put back (Gets - Puts). A leak shows up as this value growing monotonically
// while traffic stays flat.
func (s PoolStats) InFlight() uint64 {
	if s.Puts >= s.Gets {
		return 0
	}
	return s.Gets - s.Puts
}

// stats snapshots one ring pool across all shards.
// Uses two passes (puts/alloc first, gets second) so cross-shard concurrent
// get->put pairs preserve Gets >= Puts and Gets >= Alloc without underflow.
func (p *ringPool[T]) stats() PoolStats {
	st := PoolStats{ByteSize: p.byteSize}
	for i := range p.shards {
		s := &p.shards[i]
		s.mu.Lock()
		n := s.n
		s.mu.Unlock()
		st.Puts += s.puts.Load()
		st.RingHit += s.ringHit.Load()
		st.PoolHit += s.poolHit.Load()
		st.Alloc += s.alloc.Load()
		st.Demoted += s.demoted.Load()
		st.Occupancy += n
		st.Max += len(s.buf)
	}
	for i := range p.shards {
		st.Gets += p.shards[i].gets.Load()
	}
	return st
}

// PacketBufferPoolStats returns snapshots of the GC-surviving packet buffer
// pools. Remote UDP addresses are now embedded directly inside packetBuffer, so
// the third return value is always zero-valued for API compatibility.
func PacketBufferPoolStats() (buffer, large, addr PoolStats) {
	if !packetBufferPoolsReady.Load() {
		return PoolStats{}, PoolStats{}, PoolStats{}
	}
	return getBufferPool().stats(), getLargeBufferPool().stats(), PoolStats{}
}

var configuredPacketBufferBudget atomic.Int64

// SetPacketBufferByteBudget overrides the per-ring byte budget for
// bufferPool and largeBufferPool. Call this at startup before the first QUIC
// packet buffer is acquired (e.g. from the host application's init). Values
// are clamped to [minPacketBufferByteBudget, maxPacketBufferByteBudget];
// non-positive values are ignored.
func SetPacketBufferByteBudget(bytes int) {
	if bytes <= 0 {
		return
	}
	configuredPacketBufferBudget.Store(int64(clampPacketBufferBudget(bytes)))
}

func clampPacketBufferBudget(bytes int) int {
	if bytes < minPacketBufferByteBudget {
		return minPacketBufferByteBudget
	}
	if bytes > maxPacketBufferByteBudget {
		return maxPacketBufferByteBudget
	}
	return bytes
}

// computePacketBufferBudget returns the per-ring byte budget for bufferPool
// and largeBufferPool: an explicit SetPacketBufferByteBudget override if set,
// otherwise derived from GOMEMLIMIT (if configured), or maxPacketBufferByteBudget.
func computePacketBufferBudget() int {
	if v := configuredPacketBufferBudget.Load(); v > 0 {
		return int(v)
	}
	if lim := debug.SetMemoryLimit(-1); lim > 0 {
		return computePacketBufferBudgetForLimit(lim)
	}
	return maxPacketBufferByteBudget
}

func computePacketBufferBudgetForLimit(lim int64) int {
	if lim <= 0 || lim == math.MaxInt64 {
		return maxPacketBufferByteBudget
	}
	budget := lim / packetBufferBudgetDivisor
	if budget >= int64(maxPacketBufferByteBudget) {
		return maxPacketBufferByteBudget
	}
	if budget <= int64(minPacketBufferByteBudget) {
		return minPacketBufferByteBudget
	}
	return int(budget)
}

// ringCapacity returns the ring capacity for a buffer of bufSize bytes given
// a per-ring byte budget, rounded down to a power of two (at least ringPoolShards).
func ringCapacity(bufSize, byteBudget int) int {
	n := byteBudget / bufSize
	c := ringPoolShards
	for c*2 <= n {
		c *= 2
	}
	return c
}

// initPools lazily initializes the GC-surviving pools and starts the
// background coarse clock / sweeper. It is invoked via sync.Once from the
// getters above, so the ring storage is only allocated when a QUIC connection
// first needs it.
func initPools() {
	budget := computePacketBufferBudget()
	bufferPool = newRingPool(func() *packetBuffer {
		pb := &packetBuffer{Data: make([]byte, 0, protocol.MaxPacketBufferSize)}
		pb.udpAddr.IP = pb.ipBuf[:0]
		return pb
	}, ringCapacity(protocol.MaxPacketBufferSize, budget), int(unsafe.Sizeof(packetBuffer{}))+protocol.MaxPacketBufferSize)
	largeBufferPool = newRingPool(func() *packetBuffer {
		pb := &packetBuffer{Data: make([]byte, 0, protocol.MaxLargePacketBufferSize)}
		pb.udpAddr.IP = pb.ipBuf[:0]
		return pb
	}, ringCapacity(protocol.MaxLargePacketBufferSize, budget), int(unsafe.Sizeof(packetBuffer{}))+protocol.MaxLargePacketBufferSize)
	packetBufferPoolsReady.Store(true)

	// Background coarse clock and sweeper: ticks poolCoarseTick once per second
	// and periodically demotes expired objects from each ring into the
	// GC-cleared overflow pool, so an idle process's peak memory is actually
	// released on the next GC.
	go func() {
		const (
			sweepIntervalTicks = poolTTLTicks / 2
			trimIntervalTicks  = 30
		)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for range t.C {
			tick := poolCoarseTick.Add(1)
			if tick%sweepIntervalTicks == 0 {
				bufferPool.sweep(tick)
				largeBufferPool.sweep(tick)
			}
			if tick%trimIntervalTicks == 0 {
				ackhandler.TrimPools()
				wire.TrimPools()
				utils.TrimTimerPool()
			}
		}
	}()
}
