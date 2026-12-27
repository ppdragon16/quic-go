package utils

import (
	"runtime"
	"sync"
	"testing"
)

type pooledObj struct{ v int }

func TestPoolSurvivesGC(t *testing.T) {
	p := NewPool(func() *pooledObj { return &pooledObj{} }, 16)
	o := p.Get()
	o.v = 42
	p.Put(o)

	runtime.GC()
	runtime.GC()

	if got := p.Get(); got != o {
		t.Fatalf("pool did not survive GC: got %p, want the recycled %p", got, o)
	}
}

func TestPoolIsBounded(t *testing.T) {
	const max = 8
	p := NewPool(func() *pooledObj { return &pooledObj{} }, max)
	for i := 0; i < max*3; i++ {
		p.Put(&pooledObj{})
	}
	if got := p.Len(); got != max {
		t.Fatalf("pool retained %d values, want the bound %d", got, max)
	}
	if p.Get() == nil {
		t.Fatal("Get returned nil after over-Put")
	}
}

func TestPoolEmptyUsesNewFn(t *testing.T) {
	p := NewPool(func() *pooledObj { return &pooledObj{v: 7} }, 4)
	if got := p.Get(); got == nil || got.v != 7 {
		t.Fatalf("empty pool did not use newFn: %+v", got)
	}
}

func TestPoolWorksForSlices(t *testing.T) {
	p := NewPool(func() []int { return make([]int, 0, 4) }, 4)
	s := p.Get()
	s = append(s, 1, 2, 3)
	p.Put(s[:0])
	got := p.Get()
	if cap(got) != 4 {
		t.Fatalf("pooled slice lost its capacity: cap=%d, want 4", cap(got))
	}
}

func TestPoolTrim(t *testing.T) {
	t.Run("no trim immediately after burst, trims on second idle sweep keeping LIFO tail", func(t *testing.T) {
		// Single-shard pool (max=15 < 16) for deterministic checks.
		p1 := NewPool(func() *pooledObj { return &pooledObj{} }, 15)
		p1.warmPerShard = 2
		for i := range 12 {
			p1.Put(&pooledObj{v: i})
		}
		if got := p1.Trim(); got != 0 {
			t.Fatalf("first Trim after burst trimmed %d, want 0", got)
		}
		if got := p1.Len(); got != 12 {
			t.Fatalf("Len after first Trim = %d, want 12", got)
		}
		if got := p1.Trim(); got != 10 {
			t.Fatalf("second idle Trim trimmed %d, want 10", got)
		}
		if got := p1.Len(); got != 2 {
			t.Fatalf("Len after second Trim = %d, want 2", got)
		}
		if got := cap(p1.shards[0].buf); got != 2 {
			t.Fatalf("backing slice cap after Trim = %d, want 2", got)
		}
		// Hottest LIFO entries (v=11, v=10) must be kept.
		if g1 := p1.Get(); g1.v != 11 {
			t.Fatalf("first Get after Trim = %d, want 11", g1.v)
		}
		if g2 := p1.Get(); g2.v != 10 {
			t.Fatalf("second Get after Trim = %d, want 10", g2.v)
		}
	})

	t.Run("preserves active working set plus warm floor", func(t *testing.T) {
		p := NewPool(func() *pooledObj { return &pooledObj{} }, 15)
		p.warmPerShard = 2
		for i := range 12 {
			p.Put(&pooledObj{v: i})
		}
		_ = p.Trim() // sets minLen=12

		// Pop 4 items (working set = 4, minLen drops to 8) and return them.
		popped := make([]*pooledObj, 4)
		for i := range popped {
			popped[i] = p.Get()
		}
		p.PutBatch(popped)

		// Should keep working set (4) + warm (2) = 6, trimming 6.
		if got := p.Trim(); got != 6 {
			t.Fatalf("Trim trimmed %d, want 6", got)
		}
		if got := p.Len(); got != 6 {
			t.Fatalf("Len = %d, want 6", got)
		}
	})

	t.Run("reclaims oversized backing slice when n <= warm including empty", func(t *testing.T) {
		p := NewPool(func() *pooledObj { return &pooledObj{} }, 12)
		p.warmPerShard = 2
		// Inflate backing slice cap beyond max(warm*2, 16) == 16.
		p.shards[0].buf = make([]*pooledObj, 0, 64)
		for i := range 2 {
			p.Put(&pooledObj{v: i})
		}
		_ = p.Trim() // sets minLen=2
		_ = p.Trim() // shrinks backing slice cap from 64 to 2
		if got := cap(p.shards[0].buf); got != 2 {
			t.Fatalf("cap for n=2 = %d, want 2", got)
		}

		// Empty shard with oversized backing slice shrinks to nil.
		_ = p.Get()
		_ = p.Get()
		p.shards[0].buf = make([]*pooledObj, 0, 64)
		p.shards[0].minLen = 0
		_ = p.Trim()
		if p.shards[0].buf != nil {
			t.Fatalf("expected nil backing slice for empty oversized shard, got cap=%d", cap(p.shards[0].buf))
		}
	})

	t.Run("caps warmPerShard at 16 for large pools", func(t *testing.T) {
		p := NewPool(func() *pooledObj { return &pooledObj{} }, 4096)
		if p.warmPerShard != 16 {
			t.Fatalf("warmPerShard = %d, want 16", p.warmPerShard)
		}
		for i := range 2048 {
			p.Put(&pooledObj{v: i})
		}
		_ = p.Trim()
		_ = p.Trim()
		// 8 shards * 16 warmPerShard = 128 max retained after two idle trims.
		if got := p.Len(); got > 128 {
			t.Fatalf("Len after two idle trims = %d, want <= 128", got)
		}
	})

	t.Run("concurrent Get Put PutBatch Trim", func(t *testing.T) {
		p := NewPool(func() *pooledObj { return &pooledObj{} }, 128)
		var wg sync.WaitGroup
		stop := make(chan struct{})
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var batch []*pooledObj
				for {
					select {
					case <-stop:
						return
					default:
						for range 8 {
							batch = append(batch, p.Get())
						}
						p.PutBatch(batch[:4])
						for _, v := range batch[4:] {
							p.Put(v)
						}
						batch = batch[:0]
					}
				}
			}()
		}
		for range 20 {
			_ = p.Trim()
			runtime.Gosched()
		}
		close(stop)
		wg.Wait()
	})
}
