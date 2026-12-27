package utils

import (
	"math"
	"time"
)

// A Timer wrapper that behaves correctly when resetting
type Timer struct {
	t        *time.Timer
	read     bool
	deadline time.Time
}

// NewTimer creates a new timer that is not set
func NewTimer() *Timer {
	return &Timer{t: time.NewTimer(time.Duration(math.MaxInt64))}
}

// Chan returns the channel of the wrapped timer
func (t *Timer) Chan() <-chan time.Time {
	return t.t.C
}

// Reset the timer, no matter whether the value was read or not
func (t *Timer) Reset(deadline time.Time) {
	t.ResetWithNow(deadline, time.Time{})
}

// ResetWithNow resets the timer using the caller's timestamp now instead of
// calling time.Now() internally. If now is zero, time.Until(deadline) is used.
func (t *Timer) ResetWithNow(deadline, now time.Time) {
	if deadline.Equal(t.deadline) && !t.read {
		// No need to reset the timer
		return
	}

	// Since Go 1.23, time.Timer.Stop and time.Timer.Reset synchronously clear
	// any unread value from t.t.C, so no manual channel drain is required and
	// Reset can be called directly without a preceding Stop().
	if deadline.IsZero() {
		t.t.Stop()
	} else {
		var d time.Duration
		if now.IsZero() {
			d = time.Until(deadline)
		} else {
			d = deadline.Sub(now)
		}
		t.t.Reset(d)
	}

	t.read = false
	t.deadline = deadline
}

// SetRead should be called after the value from the chan was read
func (t *Timer) SetRead() {
	t.read = true
}

func (t *Timer) Deadline() time.Time {
	return t.deadline
}

// Stop stops the timer
func (t *Timer) Stop() {
	t.t.Stop()
	t.read = true            // prevent Reset from attempting to drain an empty channel
	t.deadline = time.Time{} // prevent Reset from short-circuiting on a stopped timer
}

var timerPool = NewPool(NewTimer, 256)

// GetTimer returns a stopped *Timer from the shared pool (or allocates one).
func GetTimer() *Timer {
	return timerPool.Get()
}

// PutTimer stops t and returns it to the shared pool for reuse.
func PutTimer(t *Timer) {
	if t == nil {
		return
	}
	t.Stop()
	timerPool.Put(t)
}

// TrimTimerPool drops idle timers retained beyond the warm floor.
func TrimTimerPool() {
	timerPool.Trim()
}
