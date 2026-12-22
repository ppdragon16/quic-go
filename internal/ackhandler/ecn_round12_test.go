package ackhandler

import (
	"testing"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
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
