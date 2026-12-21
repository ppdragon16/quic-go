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
		pushed, closed := q.Push(receivedPacket{data: []byte{byte(i)}})
		require.True(t, pushed)
		require.False(t, closed)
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
		pushed, closed := q.Push(receivedPacket{data: []byte{byte(i)}})
		require.True(t, pushed)
		require.False(t, closed)
	}
	require.Equal(t, 19, q.Len())

	// Advance head again and force wraparound without growing.
	n = q.PopBatch(dst[:])
	require.Equal(t, 8, n)
	for i := 0; i < 8; i++ {
		require.Equal(t, byte(5+i), dst[i].data[0])
	}
	for i := 24; i < 36; i++ {
		pushed, closed := q.Push(receivedPacket{data: []byte{byte(i)}})
		require.True(t, pushed)
		require.False(t, closed)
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

func TestReceivedPacketQueuePushBatchWraparoundAndGrowth(t *testing.T) {
	var q receivedPacketQueue
	q.init()

	n0, closed0 := q.PushBatch(nil)
	require.Equal(t, 0, n0)
	require.False(t, closed0)
	select {
	case <-q.Chan():
		t.Fatal("empty PushBatch must not signal")
	default:
	}

	// Push 10 packets into empty queue: single signal.
	batch1 := make([]receivedPacket, 10)
	for i := range batch1 {
		batch1[i] = receivedPacket{data: []byte{byte(i)}}
	}
	n1, closed1 := q.PushBatch(batch1)
	require.Equal(t, 10, n1)
	require.False(t, closed1)
	require.Equal(t, 10, q.Len())
	select {
	case <-q.Chan():
	default:
		t.Fatal("expected signal after PushBatch into empty queue")
	}
	select {
	case <-q.Chan():
		t.Fatal("expected only a single signal")
	default:
	}

	// Pop 6 so head == 6, count == 4, cap == 16.
	var dst [32]receivedPacket
	require.Equal(t, 6, q.PopBatch(dst[:6]))
	for i := 0; i < 6; i++ {
		require.Equal(t, byte(i), dst[i].data[0])
	}

	// Push 8 more: tail wraps around without growing (4 + 8 = 12 <= 16).
	// Queue was non-empty so no new signal should be emitted.
	batch2 := make([]receivedPacket, 8)
	for i := range batch2 {
		batch2[i] = receivedPacket{data: []byte{byte(10 + i)}}
	}
	n2, closed2 := q.PushBatch(batch2)
	require.Equal(t, 8, n2)
	require.False(t, closed2)
	require.Equal(t, 12, q.Len())
	select {
	case <-q.Chan():
		t.Fatal("PushBatch into non-empty queue should not emit extra signal")
	default:
	}

	// Push 10 more while wrapped and partially full (count == 12, cap == 16 -> grows to 32).
	batch3 := make([]receivedPacket, 10)
	for i := range batch3 {
		batch3[i] = receivedPacket{data: []byte{byte(18 + i)}}
	}
	n3, closed3 := q.PushBatch(batch3)
	require.Equal(t, 10, n3)
	require.False(t, closed3)
	require.Equal(t, 22, q.Len())

	// Drain and verify exact FIFO ordering (6..27).
	expected := byte(6)
	for q.Len() > 0 {
		got := q.PopBatch(dst[:7])
		require.Greater(t, got, 0)
		for i := 0; i < got; i++ {
			require.Equal(t, expected, dst[i].data[0])
			expected++
		}
	}
	require.Equal(t, byte(28), expected)
}

func TestReceivedPacketQueuePushBatchOverflowReleasesBuffers(t *testing.T) {
	var q receivedPacketQueue
	q.init()

	// Pre-fill close to maxReceivedPacketsCap.
	const prefill = maxReceivedPacketsCap - 4
	pre := make([]receivedPacket, prefill)
	for i := range pre {
		pre[i] = receivedPacket{data: []byte{byte(i)}}
	}
	nPre, closedPre := q.PushBatch(pre)
	require.Equal(t, prefill, nPre)
	require.False(t, closedPre)
	require.Equal(t, prefill, q.Len())

	// Drain initial signal.
	<-q.Chan()

	// Create 10 packets backed by real pooled packetBuffers; only 4 should fit
	// and the remaining 6 overflow buffers must be released cleanly.
	before, _, _ := PacketBufferPoolStats()
	pkts := make([]receivedPacket, 10)
	for i := range pkts {
		buf := getPacketBuffer()
		buf.Data = append(buf.Data, byte(i))
		pkts[i] = receivedPacket{data: buf.Data, buffer: buf}
	}
	// Make one overflow buffer shared (refCount == 2) to verify Decrement/MaybeRelease
	// does not panic and leaves refCount == 1 for the other owner.
	sharedOverflow := pkts[9].buffer
	sharedOverflow.Split()

	pushed, closed := q.PushBatch(pkts)
	require.Equal(t, 4, pushed)
	require.False(t, closed)
	require.Equal(t, maxReceivedPacketsCap, q.Len())

	// Shared overflow buffer should now have refCount == 1; releasing our ref must not panic.
	sharedOverflow.Release()

	// Release the 4 accepted buffers by draining the queue.
	q.Drain(func(p receivedPacket) {
		if p.buffer != nil {
			p.buffer.Release()
		}
	})
	after, _, _ := PacketBufferPoolStats()
	require.Equal(t, before.InFlight(), after.InFlight(), "overflow buffers leaked on PushBatch")
}
