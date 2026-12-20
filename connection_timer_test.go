package quic

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func (t *connectionTimer) Deadline() time.Time { return t.deadline }

func TestConnectionTimerModes(t *testing.T) {
	now := time.Now()

	t.Run("idle timeout", func(t *testing.T) {
		timer := newTimer()
		timer.SetTimer(now.Add(time.Hour), time.Time{}, time.Time{}, time.Time{})
		require.Equal(t, now.Add(time.Hour), timer.Deadline())
	})

	t.Run("ACK timer", func(t *testing.T) {
		timer := newTimer()
		timer.SetTimer(now.Add(time.Hour), now.Add(time.Minute), time.Time{}, time.Time{})
		require.Equal(t, now.Add(time.Minute), timer.Deadline())
	})

	t.Run("loss timer", func(t *testing.T) {
		timer := newTimer()
		timer.SetTimer(now.Add(time.Hour), now.Add(time.Minute), now.Add(time.Second), time.Time{})
		require.Equal(t, now.Add(time.Second), timer.Deadline())
	})

	t.Run("pacing timer", func(t *testing.T) {
		timer := newTimer()
		timer.SetTimer(now.Add(time.Hour), now.Add(time.Minute), now.Add(time.Second), now.Add(time.Millisecond))
		require.Equal(t, now.Add(time.Millisecond), timer.Deadline())
	})
}

func TestConnectionTimerReset(t *testing.T) {
	now := time.Now()
	timer := newTimer()
	timer.SetTimer(now.Add(time.Hour), now.Add(time.Minute), time.Time{}, time.Time{})
	require.Equal(t, now.Add(time.Minute), timer.Deadline())
	timer.SetRead()

	timer.SetTimer(now.Add(time.Hour), now.Add(time.Minute), time.Time{}, time.Time{})
	require.Equal(t, now.Add(time.Hour), timer.Deadline())
}

func TestConnectionTimerSendImmediately(t *testing.T) {
	now := time.Now()
	timer := newTimer()
	timer.SetTimer(now.Add(time.Hour), now.Add(time.Minute), time.Time{}, time.Time{})
	require.Equal(t, now.Add(time.Minute), timer.Deadline())
	timer.SetRead()

	timer.SetTimer(now.Add(time.Hour), now.Add(time.Minute), time.Time{}, deadlineSendImmediately)
	require.Equal(t, deadlineSendImmediately, timer.Deadline())
}

func TestConnectionTimerLazyForwardShift(t *testing.T) {
	now := time.Now()
	timer := newTimer()
	defer timer.Stop()

	t1 := now.Add(15 * time.Millisecond)
	t2 := now.Add(100 * time.Millisecond)
	tEarlier := now.Add(25 * time.Millisecond)

	// Arm at t1.
	timer.SetTimerWithNow(now.Add(time.Hour), t1, time.Time{}, time.Time{}, now)
	require.Equal(t, t1, timer.Deadline())
	require.Equal(t, t1, timer.armedDeadline)

	// Forward shift to t2: logical deadline updates, underlying armedDeadline stays at t1.
	timer.SetTimerWithNow(now.Add(time.Hour), t2, time.Time{}, time.Time{}, now)
	require.Equal(t, t2, timer.Deadline())
	require.Equal(t, t1, timer.armedDeadline)

	// When the earlier armed timer (t1) fires, HandleFired reports early=true
	// and records t1 (not t2) as last, so re-arming with ackAlarm=t2 does NOT drop t2.
	select {
	case <-timer.Chan():
	case <-time.After(time.Second):
		t.Fatal("timer should have fired at t1")
	}
	now2, early := timer.HandleFired()
	require.True(t, early)
	require.False(t, now2.IsZero())

	timer.SetTimerWithNow(now.Add(time.Hour), t2, time.Time{}, time.Time{}, now2)
	require.Equal(t, t2, timer.Deadline())
	require.Equal(t, t2, timer.armedDeadline)

	// Backward shift to an earlier deadline (tEarlier > t1, tEarlier < t2) resets immediately.
	timer.SetTimerWithNow(now.Add(time.Hour), t2, tEarlier, time.Time{}, now2)
	require.Equal(t, tEarlier, timer.Deadline())
	require.Equal(t, tEarlier, timer.armedDeadline)
	select {
	case <-timer.Chan():
	case <-time.After(time.Second):
		t.Fatal("timer should have fired for earlier deadline")
	}
	_, early = timer.HandleFired()
	require.False(t, early)
}
