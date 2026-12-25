package ackhandler

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func TestResetForRetryClearsProbeState(t *testing.T) {
	rttStats := &utils.RTTStats{}
	sph := newSentPacketHandler(0, 1200, rttStats, false, false, protocol.PerspectiveClient, nil, utils.DefaultLogger, nil)

	now := time.Now()
	sph.SentPacket(now, 0, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.EncryptionInitial, protocol.ECNNon, 1200, false, false)
	sph.SentPacket(now, 1, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption0RTT, protocol.ECNNon, 1200, false, false)

	// Simulate an outstanding PTO probe before Retry arrives.
	sph.numProbesToSend = 2
	sph.ptoMode = SendPTOInitial

	sph.ResetForRetry(now.Add(10 * time.Millisecond))

	require.Zero(t, sph.numProbesToSend)
	require.Equal(t, SendNone, sph.ptoMode)
	require.Zero(t, sph.ptoCount)
	require.Zero(t, sph.bytesInFlight)
}
