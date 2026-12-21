//go:build linux && !386 && !s390x

package quic

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
)

func TestSendQueueLinuxSendmmsgLoopback(t *testing.T) {
	senderUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { senderUDP.Close() })

	receiverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { receiverUDP.Close() })

	oob, err := newConn(senderUDP, true)
	require.NoError(t, err)
	require.True(t, oob.canWriteBatch())

	sc := newSendConn(oob, receiverUDP.LocalAddr(), packetInfo{}, utils.DefaultLogger)
	require.True(t, sc.canWriteBatch())

	q := newSendQueue(sc)

	before, _, _ := PacketBufferPoolStats()
	// Send first packet so wroteFirstPacket becomes true, then enqueue a full batch.
	const total = 7
	for i := 0; i < total; i++ {
		q.Send(getPacketWithContents([]byte(fmt.Sprintf("pkt-%d", i))), 0, protocol.ECNNon)
	}

	done := make(chan error, 1)
	go func() { done <- q.Run() }()

	require.NoError(t, receiverUDP.SetReadDeadline(time.Now().Add(2*time.Second)))
	received := make([]string, 0, total)
	buf := make([]byte, 128)
	for len(received) < total {
		n, _, err := receiverUDP.ReadFromUDP(buf)
		require.NoError(t, err)
		received = append(received, string(buf[:n]))
	}
	for i := 0; i < total; i++ {
		require.Equal(t, fmt.Sprintf("pkt-%d", i), received[i])
	}

	q.Close()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for sendQueue.Run to exit")
	}

	after, _, _ := PacketBufferPoolStats()
	require.Equal(t, before.InFlight(), after.InFlight(), "packet buffers leaked in sendmmsg loopback test")
}
