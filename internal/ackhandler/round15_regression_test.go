package ackhandler

import (
	"sync"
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

func TestResetForRetryRemovesPacketsBeforePutPacketConcurrentPool(t *testing.T) {
	// Exercise ResetForRetry concurrently with packetPool churn under -race:
	// before the fix, ResetForRetry returned p to packetPool while p remained
	// at history.ring[head], causing sentPacketHistory.Iterate to race on
	// p.PacketNumber with concurrent getPacket() callers.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					p := getPacket()
					p.PacketNumber = 9999
					putPacket(p)
				}
			}
		}()
	}
	defer func() {
		close(stop)
		wg.Wait()
	}()

	now := time.Now()
	for range 200 {
		rttStats := &utils.RTTStats{}
		sph := newSentPacketHandler(0, 1200, rttStats, false, false, protocol.PerspectiveClient, nil, utils.DefaultLogger, nil)
		for pn := protocol.PacketNumber(0); pn < 4; pn++ {
			sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.EncryptionInitial, protocol.ECNNon, 1200, false, false)
			sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption0RTT, protocol.ECNNon, 1200, false, false)
		}
		sph.ResetForRetry(now.Add(10 * time.Millisecond))
		require.Zero(t, sph.bytesInFlight)
	}
}
