package congestion

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
)

func TestCubicSenderPacerMatchesInitialPacketSize(t *testing.T) {
	rttStats := &utils.RTTStats{}
	rttStats.UpdateRTT(20*time.Millisecond, 0)

	const customPacketSize protocol.ByteCount = 1452
	cs := NewCubicSender(DefaultClock{}, rttStats, customPacketSize, false, nil)
	if cs.pacer.maxDatagramSize != customPacketSize {
		t.Fatalf("pacer.maxDatagramSize = %d, want %d", cs.pacer.maxDatagramSize, customPacketSize)
	}

	now := time.Now()
	// Drain initial burst so pacer must wait to refill one full customPacketSize.
	burst := cs.pacer.Budget(now)
	cs.OnPacketSent(now, 0, 1, burst, true)

	if cs.HasPacingBudget(now) {
		t.Fatal("expected no pacing budget immediately after draining burst")
	}
	nextSend := cs.TimeUntilSend(0)
	if nextSend.IsZero() {
		t.Fatal("expected non-zero TimeUntilSend after draining burst")
	}
	if !cs.HasPacingBudget(nextSend) {
		t.Fatalf("HasPacingBudget(TimeUntilSend) = false (budget=%d < maxDatagramSize=%d); would busy-spin",
			cs.pacer.Budget(nextSend), cs.maxDatagramSize)
	}
}
