package quic

import (
	"testing"

	"github.com/daeuniverse/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestBufferPoolSizes(t *testing.T) {
	buf1 := getPacketBuffer()
	require.Equal(t, protocol.MaxPacketBufferSize, cap(buf1.Data))
	require.Zero(t, buf1.Len())
	buf1.Data = append(buf1.Data, []byte("foobar")...)
	require.Equal(t, protocol.ByteCount(6), buf1.Len())

	buf2 := getLargePacketBuffer()
	require.Equal(t, protocol.MaxLargePacketBufferSize, cap(buf2.Data))
	require.Zero(t, buf2.Len())
}

func TestBufferPoolRelease(t *testing.T) {
	buf1 := getPacketBuffer()
	buf1.Release()
	// panics if released twice
	require.Panics(t, func() { buf1.Release() })

	// panics if wrong-sized buffers are passed
	buf2 := getLargePacketBuffer()
	buf2.Data = make([]byte, 10) // replace the underlying slice
	require.Panics(t, func() { buf2.Release() })
}

func TestBufferPoolSplitting(t *testing.T) {
	buf := getPacketBuffer()
	buf.Split()
	buf.Split()
	// now we have 3 parts
	buf.Decrement()
	buf.Decrement()
	buf.Decrement()
	require.Panics(t, func() { buf.Decrement() })
}

func TestPacketBufferBudgetScaling(t *testing.T) {
	// 32 MiB router -> clamped to 1 MiB floor per ring
	b32 := computePacketBufferBudgetForLimit(32 << 20)
	require.Equal(t, minPacketBufferByteBudget, b32)
	require.Equal(t, 512, ringCapacity(protocol.MaxPacketBufferSize, b32))
	require.Equal(t, 32, ringCapacity(protocol.MaxLargePacketBufferSize, b32))

	// 64 MiB router -> 2 MiB per ring (1024 small, 64 large)
	b64 := computePacketBufferBudgetForLimit(64 << 20)
	require.Equal(t, 2<<20, b64)
	require.Equal(t, 1024, ringCapacity(protocol.MaxPacketBufferSize, b64))
	require.Equal(t, 64, ringCapacity(protocol.MaxLargePacketBufferSize, b64))

	// 128 MiB router -> 4 MiB per ring (2048 small, 128 large)
	b128 := computePacketBufferBudgetForLimit(128 << 20)
	require.Equal(t, 4<<20, b128)
	require.Equal(t, 2048, ringCapacity(protocol.MaxPacketBufferSize, b128))
	require.Equal(t, 128, ringCapacity(protocol.MaxLargePacketBufferSize, b128))

	// 1 GiB+ host -> clamped to 8 MiB ceiling per ring (4096 small, 256 large)
	b1G := computePacketBufferBudgetForLimit(1 << 30)
	require.Equal(t, maxPacketBufferByteBudget, b1G)
	require.Equal(t, 4096, ringCapacity(protocol.MaxPacketBufferSize, b1G))
	require.Equal(t, 256, ringCapacity(protocol.MaxLargePacketBufferSize, b1G))

	// Explicit SetPacketBufferByteBudget overrides and clamps cleanly.
	prev := configuredPacketBufferBudget.Load()
	defer configuredPacketBufferBudget.Store(prev)
	SetPacketBufferByteBudget(2 << 20)
	require.Equal(t, 2<<20, computePacketBufferBudget())
	SetPacketBufferByteBudget(64 << 10) // below floor -> clamped to 1 MiB
	require.Equal(t, minPacketBufferByteBudget, computePacketBufferBudget())
	SetPacketBufferByteBudget(64 << 20) // above ceiling -> clamped to 8 MiB
	require.Equal(t, maxPacketBufferByteBudget, computePacketBufferBudget())
	SetPacketBufferByteBudget(0) // ignored
	require.Equal(t, maxPacketBufferByteBudget, computePacketBufferBudget())
}
