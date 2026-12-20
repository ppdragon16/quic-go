package quic

import (
	"time"

	"github.com/daeuniverse/quic-go/internal/utils"
)

var deadlineSendImmediately = time.Time{}.Add(42 * time.Millisecond) // any value > time.Time{} and before time.Now() is fine

type connectionTimer struct {
	timer         *utils.Timer
	last          time.Time
	deadline      time.Time // logical deadline
	armedDeadline time.Time // deadline currently armed on the underlying timer
	read          bool      // true after SetRead until the underlying timer is re-armed
}

func newTimer() *connectionTimer {
	return &connectionTimer{timer: utils.NewTimer()}
}

func (t *connectionTimer) SetRead() {
	if !t.armedDeadline.IsZero() && t.armedDeadline != deadlineSendImmediately {
		t.last = t.armedDeadline
	}
	t.read = true
	t.armedDeadline = time.Time{}
	t.timer.SetRead()
}

// HandleFired marks the underlying timer as read after <-Chan() fires.
// If the underlying timer fired early due to a deferred forward shift (i.e.
// armedDeadline < deadline and now < deadline), it returns (now, true) so the
// caller can skip the run loop body and immediately re-arm for the true
// logical deadline without triggering spurious sends.
func (t *connectionTimer) HandleFired() (now time.Time, early bool) {
	if !t.armedDeadline.IsZero() && t.armedDeadline.Before(t.deadline) {
		now = time.Now()
		if now.Before(t.deadline) {
			if t.armedDeadline != deadlineSendImmediately {
				t.last = t.armedDeadline
			}
			t.read = true
			t.armedDeadline = time.Time{}
			t.timer.SetRead()
			return now, true
		}
		if t.deadline != deadlineSendImmediately {
			t.last = t.deadline
		}
		t.read = true
		t.armedDeadline = time.Time{}
		t.timer.SetRead()
		return now, false
	}
	t.SetRead()
	return time.Time{}, false
}

func (t *connectionTimer) Chan() <-chan time.Time {
	return t.timer.Chan()
}

// SetTimer resets the timer.
// It makes sure that the deadline is strictly increasing.
// This prevents busy-looping in cases where the timer fires, but we can't actually send out a packet.
// This doesn't apply to the pacing deadline, which can be set multiple times to deadlineSendImmediately.
func (t *connectionTimer) SetTimer(idleTimeoutOrKeepAlive, ackAlarm, lossTime, pacing time.Time) {
	t.SetTimerWithNow(idleTimeoutOrKeepAlive, ackAlarm, lossTime, pacing, time.Time{})
}

// SetTimerWithNow is like SetTimer, but uses the caller's now timestamp to
// avoid an extra time.Now() call when arming the underlying timer, and defers
// forward-only shifts of the armed deadline so steady-state RX/TX loops do not
// churn the Go runtime timer heap.
func (t *connectionTimer) SetTimerWithNow(idleTimeoutOrKeepAlive, ackAlarm, lossTime, pacing, now time.Time) {
	deadline := idleTimeoutOrKeepAlive
	if !ackAlarm.IsZero() && ackAlarm.Before(deadline) && ackAlarm.After(t.last) {
		deadline = ackAlarm
	}
	if !lossTime.IsZero() && lossTime.Before(deadline) && lossTime.After(t.last) {
		deadline = lossTime
	}
	if !pacing.IsZero() && pacing.Before(deadline) {
		deadline = pacing
	}
	t.deadline = deadline
	if deadline.IsZero() {
		if !t.armedDeadline.IsZero() {
			t.timer.ResetWithNow(time.Time{}, now)
			t.armedDeadline = time.Time{}
		}
		t.read = false
		return
	}
	// Only touch the underlying runtime timer when the timer has fired (read),
	// is not currently armed, or the new deadline is earlier than what is armed.
	// Forward-only shifts are deferred: if the earlier armed timer ever fires
	// before the logical deadline, connection.run wakes once, observes nothing
	// due, and re-arms for the true logical deadline.
	if t.read || t.armedDeadline.IsZero() || deadline.Before(t.armedDeadline) {
		t.timer.ResetWithNow(deadline, now)
		t.armedDeadline = deadline
		t.read = false
	}
}

func (t *connectionTimer) Stop() {
	t.timer.Stop()
	t.read = true
	t.deadline = time.Time{}
	t.armedDeadline = time.Time{}
}
