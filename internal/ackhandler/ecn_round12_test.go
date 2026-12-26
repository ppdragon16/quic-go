package ackhandler

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func TestECNTrackerUsesPerPacketMarkingForUnmarkedInterleavedPackets(t *testing.T) {
	tr := newECNTracker(utils.DefaultLogger, nil)

	// Start ECN testing with packet 10 (ECT0).
	require.Equal(t, protocol.ECT0, tr.Mode())
	tr.SentPacket(10, protocol.ECT0)

	// Interleaved unmarked packet (e.g. pre-confirmed coalesced or ACK-only 1-RTT packet).
	tr.SentPacket(11, protocol.ECNNon)

	// Next testing packet (ECT0).
	tr.SentPacket(12, protocol.ECT0)

	// Peer ACKs packets 10, 11, 12 with ect0 == 2 (matching the 2 actual ECT0 packets).
	// Previously ecnMarking(11) guessed ECT0 and failed ECN with ECNFailedTooFewECNCounts.
	acked := []*packet{
		{PacketNumber: 10, ecn: protocol.ECT0},
		{PacketNumber: 11, ecn: protocol.ECNNon},
		{PacketNumber: 12, ecn: protocol.ECT0},
	}
	require.False(t, tr.HandleNewlyAcked(acked, 2, 0, 0))
	require.Equal(t, ecnStateCapable, tr.state)
}

func TestSentPacketHandlerLossOfUnmarkedInterleavedPacketDoesNotFailECN(t *testing.T) {
	sph := newSentPacketHandler(
		0,
		1200,
		&utils.RTTStats{},
		true,
		true,
		protocol.PerspectiveClient,
		nil,
		utils.DefaultLogger,
		nil,
	)
	sph.appDataPackets.pns = newSequentialPacketNumberGenerator(0)
	tr := sph.ecnTracker.(*ecnTracker)

	// Send 10 ECT0 testing packets with an unmarked (ECNNon) interleaved packet
	// inside the testing range; then declare the unmarked packet lost.
	now := time.Now()
	require.Equal(t, protocol.ECT0, tr.Mode())
	for i := range 5 {
		pn := sph.PopPacketNumber(protocol.Encryption1RTT)
		sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECT0, 1200, false, true)
		_ = i
	}
	unmarkedPN := sph.PopPacketNumber(protocol.Encryption1RTT)
	sph.SentPacket(now, unmarkedPN, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)
	var lastPN protocol.PacketNumber
	for range 5 {
		lastPN = sph.PopPacketNumber(protocol.Encryption1RTT)
		sph.SentPacket(now.Add(time.Second), lastPN, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECT0, 1200, false, true)
	}

	// Ack packets > unmarkedPN+3 (reordering loss of unmarkedPN) with valid ECT0 counts.
	_, err := sph.ReceivedAck(
		&wire.AckFrame{
			AckRanges: []wire.AckRange{{Smallest: unmarkedPN + 1, Largest: lastPN}},
			ECT0:      5,
		},
		protocol.Encryption1RTT,
		now.Add(2*time.Second),
	)
	require.NoError(t, err)
	require.Zero(t, tr.numLostTesting, "loss of unmarked ECNNon packet must not increment numLostTesting")
	require.Equal(t, ecnStateCapable, tr.state)
}
