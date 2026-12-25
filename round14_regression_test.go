package quic

import (
	"testing"

	"github.com/daeuniverse/quic-go/internal/handshake"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
	tls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"
)

func TestHandshakeConfirmedDropsHandshakeKeysEvenWithInitialKeysPresent(t *testing.T) {
	cs := handshake.NewCryptoSetupClient(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		&wire.TransportParameters{},
		&tls.Config{ServerName: "example.com"},
		false,
		&utils.RTTStats{},
		nil,
		utils.DefaultLogger,
		protocol.Version1,
	)
	defer cs.Close()

	// Before confirmation, initial keys exist and handshake keys are not yet available.
	_, err := cs.GetHandshakeOpener()
	require.ErrorIs(t, err, handshake.ErrKeysNotYetAvailable)

	// Confirm handshake while initial keys are still present (e.g. server coalesced
	// HANDSHAKE_DONE before client sent a Handshake packet).
	cs.SetHandshakeConfirmed()

	// Must now report ErrKeysDropped (not ErrKeysNotYetAvailable), preventing DoS panic.
	_, err = cs.GetHandshakeOpener()
	require.ErrorIs(t, err, handshake.ErrKeysDropped)
	_, err = cs.GetHandshakeSealer()
	require.ErrorIs(t, err, handshake.ErrKeysDropped)
}

func TestPoolStatsUnderflowSaturation(t *testing.T) {
	st := PoolStats{Gets: 10, Puts: 12, Alloc: 15}
	require.Equal(t, uint64(0), st.InFlight())
	require.Equal(t, float64(0), st.HitRate())
}

func TestTryQueueingUndecryptableAfterHandshakeCompleteDoesNotPanic(t *testing.T) {
	c := &connection{
		handshakeComplete: true,
		logger:            utils.DefaultLogger,
	}
	require.False(t, c.tryQueueingUndecryptablePacket(receivedPacket{}, 0))
}
