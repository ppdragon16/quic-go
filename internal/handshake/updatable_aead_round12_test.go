package handshake

import (
	"testing"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

func TestUpdatableAEADSetLargestAckedMonotonic(t *testing.T) {
	a := &updatableAEAD{
		firstSentWithCurrentKey: 5,
		numRcvdWithCurrentKey:   1,
		largestAcked:            protocol.InvalidPacketNumber,
	}
	require.NoError(t, a.SetLargestAcked(20))
	require.Equal(t, protocol.PacketNumber(20), a.largestAcked)

	// Out-of-order ACK with smaller largestAcked must not regress a.largestAcked.
	require.NoError(t, a.SetLargestAcked(10))
	require.Equal(t, protocol.PacketNumber(20), a.largestAcked)
}
