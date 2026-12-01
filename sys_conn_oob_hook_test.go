// SPDX-License-Identifier: AGPL-3.0-only

//go:build darwin || linux || freebsd

package quic

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/ipv4"

	"github.com/daeuniverse/quic-go/internal/protocol"
)

// wrappingOOBConn stands in for the hysteria2 obfuscation wrapper: it brings
// its own batch reader and reports that it sends through WriteMsgUDP, so
// quic-go must not touch the raw fd itself.
type wrappingOOBConn struct {
	*net.UDPConn
	batchCalls atomic.Int32
	sendCalls  atomic.Int32
	batch      batchConn
}

func (c *wrappingOOBConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	c.batchCalls.Add(1)
	return c.batch.ReadBatch(ms, flags)
}

func (c *wrappingOOBConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	c.sendCalls.Add(1)
	return c.UDPConn.WriteMsgUDP(b, oob, addr)
}

// OOBSendThrough marks the conn as owning its sends.
func (c *wrappingOOBConn) OOBSendThrough() {}

// TestOOBConnReadsThroughConnBatch pins the delegation: when the conn brings a
// ReadBatch, quic-go reads through it instead of recvmmsg on the raw fd. The
// fd path would hand a wrapping conn's transformed datagrams to QUIC without
// letting the conn undo the transformation.
func TestOOBConnReadsThroughConnBatch(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })

	wrapped := &wrappingOOBConn{UDPConn: server, batch: ipv4.NewPacketConn(server)}
	oobConn, err := newConn(wrapped, true)
	require.NoError(t, err)

	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	_, err = client.Write([]byte("hello"))
	require.NoError(t, err)

	packet, err := oobConn.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, []byte("hello"), packet.data)
	require.GreaterOrEqual(t, wrapped.batchCalls.Load(), int32(1),
		"the conn's ReadBatch was not used")
}

// TestOOBConnSendsThroughConn pins the send half: a conn that implements the
// marker gets the bytes and the ancillary data through WriteMsgUDP instead of
// having them marshalled onto the raw fd.
func TestOOBConnSendsThroughConn(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })

	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { peer.Close() })

	wrapped := &wrappingOOBConn{UDPConn: server, batch: ipv4.NewPacketConn(server)}
	oobConn, err := newConn(wrapped, true)
	require.NoError(t, err)

	payload := []byte("ping")
	n, err := oobConn.WritePacket(payload, peer.LocalAddr(), nil, 0, protocol.ECNUnsupported)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	require.Equal(t, int32(1), wrapped.sendCalls.Load(), "WriteMsgUDP was not used")

	require.NoError(t, peer.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	got, _, err := peer.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, payload, buf[:got])
}

// TestOOBConnPlainConnKeepsRawPath is the guard against a behaviour change for
// ordinary sockets: a *net.UDPConn implements neither hook, so the raw path
// stays in charge and no WriteMsgUDP is involved.
func TestOOBConnPlainConnKeepsRawPath(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })

	_, isBatch := any(server).(batchConn)
	require.False(t, isBatch, "*net.UDPConn must not satisfy batchConn")

	oobConn, err := newConn(server, true)
	require.NoError(t, err)
	_, delegates := any(oobConn.read).(*wrappedOOBRead)
	require.False(t, delegates, "plain socket must keep the fd reader")

	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { peer.Close() })
	payload := []byte("raw")
	n, err := oobConn.WritePacket(payload, peer.LocalAddr(), nil, 0, protocol.ECNUnsupported)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
}
