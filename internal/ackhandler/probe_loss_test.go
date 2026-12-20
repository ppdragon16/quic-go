// SPDX-License-Identifier: AGPL-3.0-only

package ackhandler

import (
	"slices"
	"sync"
	"testing"
	"time"

	congestionExt "github.com/daeuniverse/quic-go/congestion"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
)

// recordingCC captures the congestion events the handler reports. It models
// what a real controller does with them: rebuild in-flight as the reported
// priorInFlight minus the reported acked and lost bytes.
type recordingCC struct {
	losses []congestionExt.LostPacketInfo
	events []recordedCongestionEvent
}

type recordedCongestionEvent struct {
	priorInFlight congestionExt.ByteCount
	acked         []congestionExt.AckedPacketInfo
	lost          []congestionExt.LostPacketInfo
}

func (c *recordingCC) SetRTTStatsProvider(congestionExt.RTTStatsProvider) {}
func (c *recordingCC) TimeUntilSend(congestionExt.ByteCount) time.Time    { return time.Time{} }
func (c *recordingCC) HasPacingBudget(time.Time) bool                     { return true }
func (c *recordingCC) OnPacketSent(time.Time, congestionExt.ByteCount, congestionExt.PacketNumber, congestionExt.ByteCount, bool) {
}
func (c *recordingCC) CanSend(congestionExt.ByteCount) bool { return true }
func (c *recordingCC) MaybeExitSlowStart()                  {}
func (c *recordingCC) OnPacketAcked(congestionExt.PacketNumber, congestionExt.ByteCount, congestionExt.ByteCount, time.Time) {
}
func (c *recordingCC) OnCongestionEvent(pn congestionExt.PacketNumber, lost, _ congestionExt.ByteCount) {
	c.losses = append(c.losses, congestionExt.LostPacketInfo{PacketNumber: pn, BytesLost: lost})
}
func (c *recordingCC) OnCongestionEventEx(prior congestionExt.ByteCount, _ time.Time, acked []congestionExt.AckedPacketInfo, lost []congestionExt.LostPacketInfo) {
	c.events = append(c.events, recordedCongestionEvent{prior, slices.Clone(acked), slices.Clone(lost)})
}
func (c *recordingCC) OnRetransmissionTimeout(bool)                 {}
func (c *recordingCC) SetMaxDatagramSize(congestionExt.ByteCount)   {}
func (c *recordingCC) InSlowStart() bool                            { return false }
func (c *recordingCC) InRecovery() bool                             { return false }
func (c *recordingCC) GetCongestionWindow() congestionExt.ByteCount { return 1 << 20 }

// controllerInFlight is the in-flight count a controller derives from one
// event: priorInFlight minus everything it was told about.
func (e recordedCongestionEvent) controllerInFlight() congestionExt.ByteCount {
	n := e.priorInFlight
	for _, a := range e.acked {
		n -= a.BytesAcked
	}
	for _, l := range e.lost {
		n -= l.BytesLost
	}
	return n
}

// TestProbeLossIsNotReportedAsCongestion pins the path-MTU-probe accounting:
// a lost probe leaves in-flight but is not a congestion signal, so it must not
// appear in the reported loss set, and the reported priorInFlight must be
// reduced by it so the controller's rebuilt in-flight still matches the
// handler's.
//
// Scenario: probe(1450) + three data packets, the last one acked. The ACK's
// reordering threshold declares exactly the probe lost.
func TestProbeLossIsNotReportedAsCongestion(t *testing.T) {
	now := time.Unix(1000, 0)
	h := newSentPacketHandler(0, 1200, &utils.RTTStats{}, true, false, protocol.PerspectiveServer, nil, utils.DefaultLogger, nil)
	h.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	cc := &recordingCC{}
	h.SetCongestionControl(cc)

	send := func(size protocol.ByteCount, probe bool) protocol.PacketNumber {
		pn := h.PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil,
			[]Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, size, probe, true)
		return pn
	}

	probe := send(1450, true)
	_, _ = send(1200, false), send(1200, false)
	p3 := send(1200, false)
	priorBeforeAck := h.bytesInFlight
	// Ack the highest packet soon after sending: the reordering threshold
	// (3) then declares only the probe lost, while the small RTT sample keeps
	// the time threshold out of play.
	if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(p3)}, protocol.Encryption1RTT, now.Add(10*time.Millisecond)); err != nil {
		t.Fatalf("ReceivedAck: %v", err)
	}
	if len(cc.events) != 1 {
		t.Fatalf("events = %d, want 1", len(cc.events))
	}
	ev := cc.events[0]

	for _, l := range ev.lost {
		if protocol.PacketNumber(l.PacketNumber) == probe {
			t.Fatalf("lost probe %d reported as a congestion loss", probe)
		}
	}
	if len(ev.lost) != 0 {
		t.Fatalf("reported losses = %v, want none (only the probe was lost)", ev.lost)
	}
	// The probe's bytes are not reported, so priorInFlight carries the
	// deduction instead.
	if want := congestionExt.ByteCount(priorBeforeAck - 1450); ev.priorInFlight != want {
		t.Fatalf("reported priorInFlight = %d, want %d (prior %d minus the probe)", ev.priorInFlight, want, priorBeforeAck)
	}
	if got, want := ev.controllerInFlight(), congestionExt.ByteCount(h.bytesInFlight); got != want {
		t.Fatalf("controller in-flight = %d, handler = %d (probe accounting drifted)", got, want)
	}
	// The probe must not reach the plain loss callback either.
	for _, l := range cc.losses {
		if protocol.PacketNumber(l.PacketNumber) == probe {
			t.Fatalf("probe %d reached OnCongestionEvent", probe)
		}
	}
}

func TestTimeBasedLossCallsOnCongestionEventEx(t *testing.T) {
	now := time.Unix(1000, 0)
	h := newSentPacketHandler(0, 1200, &utils.RTTStats{}, true, false, protocol.PerspectiveServer, nil, utils.DefaultLogger, nil)
	h.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	cc := &recordingCC{}
	h.SetCongestionControl(cc)

	// Send two packets and ack only the second one: pn0 is below the
	// reordering threshold (gap=1 < 3), so it arms the time-based loss timer.
	pn0 := h.PopPacketNumber(protocol.Encryption1RTT)
	h.SentPacket(now, pn0, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)
	pn1 := h.PopPacketNumber(protocol.Encryption1RTT)
	h.SentPacket(now.Add(1*time.Millisecond), pn1, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)

	// RTT = 20ms, lossDelay = 9/8 * 20ms = 22.5ms > 21ms elapsed since pn0,
	// so pn0 stays in-flight and arms the time-based loss timer.
	if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn1)}, protocol.Encryption1RTT, now.Add(21*time.Millisecond)); err != nil {
		t.Fatalf("ReceivedAck: %v", err)
	}
	if len(cc.events) != 1 {
		t.Fatalf("events after ack = %d, want 1", len(cc.events))
	}

	lossTime := h.GetLossDetectionTimeout()
	if lossTime.IsZero() {
		t.Fatal("expected time-based loss timer to be armed")
	}
	if err := h.OnLossDetectionTimeout(lossTime); err != nil {
		t.Fatalf("OnLossDetectionTimeout: %v", err)
	}
	if len(cc.events) != 2 {
		t.Fatalf("events after loss timeout = %d, want 2", len(cc.events))
	}
	ev := cc.events[1]
	if len(ev.acked) != 0 {
		t.Fatalf("timeout event acked = %v, want empty", ev.acked)
	}
	if len(ev.lost) != 1 || protocol.PacketNumber(ev.lost[0].PacketNumber) != pn0 {
		t.Fatalf("timeout event lost = %v, want [%d]", ev.lost, pn0)
	}
	if got, want := ev.controllerInFlight(), congestionExt.ByteCount(h.bytesInFlight); got != want {
		t.Fatalf("controller in-flight = %d, handler = %d", got, want)
	}
	if len(cc.losses) != 0 {
		t.Fatalf("SendAlgorithmEx controller received legacy OnCongestionEvent losses: %v", cc.losses)
	}
}

func TestSendAlgorithmExSkipsLegacyLossCallbackOnAckLoss(t *testing.T) {
	now := time.Unix(1000, 0)
	h := newSentPacketHandler(0, 1200, &utils.RTTStats{}, true, false, protocol.PerspectiveServer, nil, utils.DefaultLogger, nil)
	h.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	cc := &recordingCC{}
	h.SetCongestionControl(cc)

	var pns [4]protocol.PacketNumber
	for i := range pns {
		pns[i] = h.PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacket(now, pns[i], protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)
	}
	if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns[3])}, protocol.Encryption1RTT, now.Add(10*time.Millisecond)); err != nil {
		t.Fatalf("ReceivedAck: %v", err)
	}
	if len(cc.losses) != 0 {
		t.Fatalf("SendAlgorithmEx controller received legacy OnCongestionEvent losses: %v", cc.losses)
	}
	if len(cc.events) != 1 || len(cc.events[0].lost) != 1 || protocol.PacketNumber(cc.events[0].lost[0].PacketNumber) != pns[0] {
		t.Fatalf("unexpected OnCongestionEventEx events: %+v", cc.events)
	}
}

func TestReceivedAckConcurrentSetCongestionControl(t *testing.T) {
	now := time.Unix(1000, 0)
	h := newSentPacketHandler(0, 1200, &utils.RTTStats{}, true, false, protocol.PerspectiveServer, nil, utils.DefaultLogger, nil)
	h.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			h.SetCongestionControl(&recordingCC{})
		}
	}()
	for i := 0; i < 100; i++ {
		pn := h.PopPacketNumber(protocol.Encryption1RTT)
		h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)
		if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, now.Add(time.Millisecond)); err != nil {
			t.Fatalf("ReceivedAck: %v", err)
		}
	}
	wg.Wait()
}
