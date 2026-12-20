package quic

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReceivedPacketQueuePopBatch(t *testing.T) {
	var q receivedPacketQueue
	q.init()

	var dst [8]receivedPacket
	require.Equal(t, 0, q.PopBatch(dst[:]))
	require.Equal(t, 0, q.PopBatch(nil))

	// Push 12 packets, pop 5 to advance head past 0, then push 12 more to wrap around.
	for i := 0; i < 12; i++ {
		require.True(t, q.Push(receivedPacket{data: []byte{byte(i)}}))
	}
	require.Equal(t, 12, q.Len())

	n := q.PopBatch(dst[:5])
	require.Equal(t, 5, n)
	for i := 0; i < 5; i++ {
		require.Equal(t, byte(i), dst[i].data[0])
	}
	require.Equal(t, 7, q.Len())

	// Push 12 more (triggers growth & wraparound).
	for i := 12; i < 24; i++ {
		require.True(t, q.Push(receivedPacket{data: []byte{byte(i)}}))
	}
	require.Equal(t, 19, q.Len())

	// Advance head again and force wraparound without growing.
	n = q.PopBatch(dst[:])
	require.Equal(t, 8, n)
	for i := 0; i < 8; i++ {
		require.Equal(t, byte(5+i), dst[i].data[0])
	}
	for i := 24; i < 36; i++ {
		require.True(t, q.Push(receivedPacket{data: []byte{byte(i)}}))
	}

	// Drain remaining 23 packets in batches of 8.
	expected := byte(13)
	for q.Len() > 0 {
		got := q.PopBatch(dst[:])
		require.Greater(t, got, 0)
		for i := 0; i < got; i++ {
			require.Equal(t, expected, dst[i].data[0])
			expected++
		}
	}
	require.Equal(t, byte(36), expected)
	require.Equal(t, 0, q.PopBatch(dst[:]))
}
