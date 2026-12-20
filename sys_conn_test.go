package quic

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestBasicConn(t *testing.T) {
	mockCtrl := gomock.NewController(t)

	c := NewMockPacketConn(mockCtrl)
	addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1234}
	c.EXPECT().ReadFrom(gomock.Any()).DoAndReturn(func(b []byte) (int, net.Addr, error) {
		data := []byte("foobar")
		require.Equal(t, protocol.MaxPacketBufferSize, len(b))
		return copy(b, data), addr, nil
	})

	conn, err := wrapConn(c)
	require.NoError(t, err)
	p, err := conn.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, []byte("foobar"), p.data)
	require.WithinDuration(t, time.Now(), p.rcvTime, scaleDuration(100*time.Millisecond))
	require.Equal(t, addr, p.remoteAddr)
	p.buffer.Release()
}

type customNetAddr string

func (a customNetAddr) Network() string { return "custom" }
func (a customNetAddr) String() string  { return string(a) }

func TestBasicConnNonUDPAddrAndErrorRelease(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	c := NewMockPacketConn(mockCtrl)

	customAddr := customNetAddr("peer-1")
	c.EXPECT().ReadFrom(gomock.Any()).DoAndReturn(func(b []byte) (int, net.Addr, error) {
		return copy(b, []byte("hello")), customAddr, nil
	})
	conn, err := wrapConn(c)
	require.NoError(t, err)
	p, err := conn.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, []byte("hello"), p.data)
	require.Equal(t, customAddr, p.remoteAddr)
	p.buffer.Release()

	before, _, _ := PacketBufferPoolStats()
	c.EXPECT().ReadFrom(gomock.Any()).Return(0, nil, errors.New("read failed"))
	_, err = conn.ReadPacket()
	require.Error(t, err)
	after, _, _ := PacketBufferPoolStats()
	require.Equal(t, before.InFlight(), after.InFlight(), "buffer leaked on basicConn.ReadPacket error")
}
