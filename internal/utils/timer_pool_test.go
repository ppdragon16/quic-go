package utils

import (
	"testing"
	"time"
)

func TestTimerPoolGetPutAndTrim(t *testing.T) {
	// Drain any pre-existing timers so the test starts cleanly.
	TrimTimerPool()
	TrimTimerPool()

	tm := GetTimer()
	if tm == nil {
		t.Fatal("GetTimer returned nil")
	}
	tm.Reset(time.Now().Add(time.Hour))
	PutTimer(tm)
	if !tm.Deadline().IsZero() {
		t.Fatal("PutTimer must stop timer and clear its deadline")
	}

	reused := GetTimer()
	if reused != tm {
		t.Fatalf("expected GetTimer to reuse %p, got %p", tm, reused)
	}
	reused.Reset(time.Now().Add(10 * time.Millisecond))
	select {
	case <-reused.Chan():
		reused.SetRead()
	case <-time.After(time.Second):
		t.Fatal("reused timer did not fire")
	}
	PutTimer(reused)
	PutTimer(nil) // nil-safe

	// Fill with extra timers and confirm two idle TrimTimerPool calls reclaim them.
	const n = 64
	timers := make([]*Timer, n)
	for i := range n {
		timers[i] = NewTimer()
	}
	for _, x := range timers {
		PutTimer(x)
	}
	TrimTimerPool()
	trimmed := timerPool.Trim()
	if trimmed == 0 {
		t.Fatal("expected second TrimTimerPool pass to drop idle timers")
	}
}
