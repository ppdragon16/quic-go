package wire

import (
	"math"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/quicvarint"

	"github.com/stretchr/testify/require"
)

func TestTransportParametersMaxIdleTimeoutZeroAndOverflow(t *testing.T) {
	encodeParam := func(val uint64) []byte {
		var b []byte
		// Include mandatory initial_source_connection_id.
		b = quicvarint.Append(b, uint64(initialSourceConnectionIDParameterID))
		b = quicvarint.Append(b, 0)
		b = quicvarint.Append(b, uint64(maxIdleTimeoutParameterID))
		var v []byte
		v = quicvarint.Append(v, val)
		b = quicvarint.Append(b, uint64(len(v)))
		b = append(b, v...)
		return b
	}

	// RFC 9000 §18.2: 0 means idle timeout disabled, must NOT be clamped to MinRemoteIdleTimeout.
	var pZero TransportParameters
	require.NoError(t, pZero.Unmarshal(encodeParam(0), protocol.PerspectiveClient))
	require.Zero(t, pZero.MaxIdleTimeout)

	// Small non-zero value is still floored to MinRemoteIdleTimeout.
	var pSmall TransportParameters
	require.NoError(t, pSmall.Unmarshal(encodeParam(100), protocol.PerspectiveClient))
	require.Equal(t, protocol.MinRemoteIdleTimeout, pSmall.MaxIdleTimeout)

	// Huge varint value must clamp to math.MaxInt64 instead of overflowing negative.
	var pOverflow TransportParameters
	require.NoError(t, pOverflow.Unmarshal(encodeParam(quicvarint.Max), protocol.PerspectiveClient))
	require.Equal(t, time.Duration(math.MaxInt64), pOverflow.MaxIdleTimeout)
}

func TestAckFrameDelayOverflowClampsToMaxInt64(t *testing.T) {
	var b []byte
	b = quicvarint.Append(b, 10)                // largest acked
	b = quicvarint.Append(b, quicvarint.Max>>1) // huge delay that would overflow shift+mul
	b = quicvarint.Append(b, 0)                 // ack range count
	b = quicvarint.Append(b, 0)                 // first ack range

	var f AckFrame
	_, err := parseAckFrame(&f, b, ackFrameType, 20, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, time.Duration(math.MaxInt64), f.DelayTime)
}
