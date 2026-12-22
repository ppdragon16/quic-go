package wire

import (
	"testing"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

func TestFrameParserEncLevelRestrictionsRound13(t *testing.T) {
	fp := NewFrameParser(false)

	appClose := &ConnectionCloseFrame{IsApplicationError: true, ErrorCode: 1}
	transportClose := &ConnectionCloseFrame{IsApplicationError: false, ErrorCode: 1}
	hsDone := &HandshakeDoneFrame{}

	require.True(t, fp.isAllowedAtEncLevel(transportClose, protocol.EncryptionInitial))
	require.True(t, fp.isAllowedAtEncLevel(transportClose, protocol.EncryptionHandshake))
	require.False(t, fp.isAllowedAtEncLevel(appClose, protocol.EncryptionInitial))
	require.False(t, fp.isAllowedAtEncLevel(appClose, protocol.EncryptionHandshake))
	require.True(t, fp.isAllowedAtEncLevel(appClose, protocol.Encryption1RTT))
	require.False(t, fp.isAllowedAtEncLevel(hsDone, protocol.Encryption0RTT))
	require.True(t, fp.isAllowedAtEncLevel(hsDone, protocol.Encryption1RTT))
}
