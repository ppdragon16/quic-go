//go:build darwin || linux || freebsd

package quic

import (
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/daeuniverse/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func isIPv4(ip net.IP) bool { return ip.To4() != nil }

func runSysConnServer(t *testing.T, network string, addr *net.UDPAddr) (*net.UDPAddr, <-chan receivedPacket) {
	t.Helper()
	udpConn, err := net.ListenUDP(network, addr)
	require.NoError(t, err)
	t.Cleanup(func() { udpConn.Close() })

	oobConn, err := newConn(udpConn, true)
	require.NoError(t, err)
	require.True(t, oobConn.capabilities().DF)

	packetChan := make(chan receivedPacket, 1)
	go func() {
		for {
			p, err := oobConn.ReadPacket()
			if err != nil {
				return
			}
			packetChan <- p
		}
	}()
	return udpConn.LocalAddr().(*net.UDPAddr), packetChan
}

// sendUDPPacketWithECN opens a new UDP socket and sends one packet with the ECN set.
// It returns the local address of the socket.
func sendUDPPacketWithECN(t *testing.T, network string, addr *net.UDPAddr, setECN func(uintptr)) net.Addr {
	conn, err := net.DialUDP(network, nil, addr)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	rawConn, err := conn.SyscallConn()
	require.NoError(t, err)
	require.NoError(t, rawConn.Control(func(fd uintptr) { setECN(fd) }))
	_, err = conn.Write([]byte("foobar"))
	require.NoError(t, err)
	return conn.LocalAddr()
}

func TestReadECNFlagsIPv4(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})

	sentFrom := sendUDPPacketWithECN(t,
		"udp4",
		addr,
		func(fd uintptr) {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 2))
		},
	)

	select {
	case p := <-packetChan:
		require.WithinDuration(t, time.Now(), p.rcvTime, scaleDuration(20*time.Millisecond))
		require.Equal(t, []byte("foobar"), p.data)
		require.Equal(t, sentFrom, p.remoteAddr)
		require.Equal(t, protocol.ECT0, p.ecn)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestReadECNFlagsIPv6(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})

	sentFrom := sendUDPPacketWithECN(t,
		"udp6",
		addr,
		func(fd uintptr) {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, 3))
		},
	)

	select {
	case p := <-packetChan:
		require.WithinDuration(t, time.Now(), p.rcvTime, scaleDuration(20*time.Millisecond))
		require.Equal(t, []byte("foobar"), p.data)
		require.Equal(t, sentFrom, p.remoteAddr)
		require.Equal(t, protocol.ECNCE, p.ecn)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestReadECNFlagsDualStack(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp", &net.UDPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 0})

	// IPv4
	sentFrom := sendUDPPacketWithECN(t,
		"udp4",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: addr.Port},
		func(fd uintptr) {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 3))
		},
	)

	select {
	case p := <-packetChan:
		require.True(t, isIPv4(p.remoteAddr.(*net.UDPAddr).IP))
		require.Equal(t, sentFrom.String(), p.remoteAddr.String())
		require.Equal(t, protocol.ECNCE, p.ecn)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}

	// IPv6
	sentFrom = sendUDPPacketWithECN(t,
		"udp6",
		&net.UDPAddr{IP: net.IPv6loopback, Port: addr.Port},
		func(fd uintptr) {
			require.NoError(t, unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, 1))
		},
	)

	select {
	case p := <-packetChan:
		require.Equal(t, sentFrom, p.remoteAddr)
		require.False(t, isIPv4(p.remoteAddr.(*net.UDPAddr).IP))
		require.Equal(t, protocol.ECT1, p.ecn)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestSendPacketsWithECNOnIPv4(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})

	c, err := net.ListenUDP("udp4", nil)
	require.NoError(t, err)
	defer c.Close()

	for _, val := range []protocol.ECN{protocol.ECNNon, protocol.ECT1, protocol.ECT0, protocol.ECNCE} {
		_, _, err = c.WriteMsgUDP([]byte("foobar"), appendIPv4ECNMsg([]byte{}, val), addr)
		require.NoError(t, err)
		select {
		case p := <-packetChan:
			require.Equal(t, []byte("foobar"), p.data)
			require.Equal(t, val, p.ecn)
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for packet")
		}
	}
}

func TestSendPacketsWithECNOnIPv6(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})

	c, err := net.ListenUDP("udp6", nil)
	require.NoError(t, err)
	defer c.Close()

	for _, val := range []protocol.ECN{protocol.ECNNon, protocol.ECT1, protocol.ECT0, protocol.ECNCE} {
		_, _, err = c.WriteMsgUDP([]byte("foobar"), appendIPv6ECNMsg([]byte{}, val), addr)
		require.NoError(t, err)
		select {
		case p := <-packetChan:
			require.Equal(t, []byte("foobar"), p.data)
			require.Equal(t, val, p.ecn)
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for packet")
		}
	}
}

func TestSysConnPacketInfoIPv4(t *testing.T) {
	// need to listen on 0.0.0.0, otherwise we won't get the packet info
	addr, packetChan := runSysConnServer(t, "udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})

	conn, err := net.DialUDP("udp4", nil, addr)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("foobar"))
	require.NoError(t, err)

	select {
	case p := <-packetChan:
		require.WithinDuration(t, time.Now(), p.rcvTime, scaleDuration(50*time.Millisecond))
		require.Equal(t, []byte("foobar"), p.data)
		require.Equal(t, conn.LocalAddr(), p.remoteAddr)
		require.True(t, p.info.addr.IsValid())
		require.True(t, isIPv4(p.info.addr.AsSlice()))
		require.Equal(t, net.IPv4(127, 0, 0, 1).String(), p.info.addr.String())
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestSysConnPacketInfoIPv6(t *testing.T) {
	// need to listen on ::, otherwise we won't get the packet info
	addr, packetChan := runSysConnServer(t, "udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0})

	conn, err := net.DialUDP("udp6", nil, addr)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("foobar"))
	require.NoError(t, err)

	select {
	case p := <-packetChan:
		require.WithinDuration(t, time.Now(), p.rcvTime, scaleDuration(20*time.Millisecond))
		require.Equal(t, []byte("foobar"), p.data)
		require.Equal(t, conn.LocalAddr(), p.remoteAddr)
		require.NotNil(t, p.info)
		require.Equal(t, net.IPv6loopback, net.IP(p.info.addr.AsSlice()))
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for packet")
	}
}

func TestSysConnPacketInfoDualStack(t *testing.T) {
	addr, packetChan := runSysConnServer(t, "udp", &net.UDPAddr{})

	// IPv4
	conn4, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: addr.Port})
	require.NoError(t, err)
	defer conn4.Close()
	_, err = conn4.Write([]byte("foobar"))
	require.NoError(t, err)

	select {
	case p := <-packetChan:
		require.True(t, isIPv4(p.remoteAddr.(*net.UDPAddr).IP))
		require.NotNil(t, p.info)
		require.True(t, p.info.addr.Is4())
		require.Equal(t, net.IPv4(127, 0, 0, 1).String(), p.info.addr.String())
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for IPv4 packet")
	}

	// IPv6
	conn6, err := net.DialUDP("udp6", nil, addr)
	require.NoError(t, err)
	defer conn6.Close()
	_, err = conn6.Write([]byte("foobar"))
	require.NoError(t, err)

	select {
	case p := <-packetChan:
		require.False(t, isIPv4(p.remoteAddr.(*net.UDPAddr).IP))
		require.NotNil(t, p.info)
		require.Equal(t, net.IPv6loopback.String(), p.info.addr.String())
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for IPv6 packet")
	}
}

// mockOOBRead simulates the platform-specific batch reader to exercise the
// shared oobConn.ReadPacket batch/refill logic without touching a real socket.
type mockOOBRead struct {
	n         int // datagrams per batch
	callCount int
	refills   []int
}

func (m *mockOOBRead) read(c *oobConn, refill int) (int, error) {
	batch := m.callCount
	m.callCount++
	m.refills = append(m.refills, refill)
	for i := 0; i < m.n; i++ {
		c.buffers[i] = &packetBuffer{Data: []byte(fmt.Sprintf("message %d", batch*m.n+i))}
	}
	return m.n, nil
}

func (m *mockOOBRead) datagram(c *oobConn, i int) (payload, oob []byte, addr *net.UDPAddr) {
	return c.buffers[i].Data, nil, nil
}

func TestOOBConnMultipleBatches(t *testing.T) {
	msgsPerBatch := batchSize/2 + 1
	r := &mockOOBRead{n: msgsPerBatch}
	c := &oobConn{read: r}

	for i := 0; i < batchSize+1; i++ {
		p, err := c.ReadPacket()
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("message %d", i), string(p.data))
	}
	require.Equal(t, 2, r.callCount)
	require.Equal(t, []int{0, msgsPerBatch}, r.refills)
}

func TestOOBConnWritePacket(t *testing.T) {
	testCases := []struct {
		name    string
		network string
		ip      net.IP
	}{
		{"IPv4", "udp4", net.IPv4(127, 0, 0, 1)},
		{"IPv6", "udp6", net.IPv6loopback},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.ip, Port: 0})
			require.NoError(t, err)
			t.Cleanup(func() { server.Close() })

			client, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.ip, Port: 0})
			require.NoError(t, err)
			t.Cleanup(func() { client.Close() })

			oobConn, err := newConn(client, true)
			require.NoError(t, err)

			n, err := oobConn.WritePacket([]byte("foobar"), server.LocalAddr(), nil, 0, protocol.ECNUnsupported)
			require.NoError(t, err)
			require.Equal(t, 6, n)

			buf := make([]byte, 1500)
			n, remote, err := server.ReadFrom(buf)
			require.NoError(t, err)
			require.Equal(t, []byte("foobar"), buf[:n])
			require.Equal(t, client.LocalAddr().String(), remote.String())
		})
	}
}

func TestOOBConnWritePacketNilAddr(t *testing.T) {
	// A nil or typed-nil destination must be rejected without panicking:
	// (*net.UDPAddr)(nil) passes the type assertion but would nil-deref in
	// udpAddr.IP.To4(). The guard runs before any socket access, so a
	// zero-value oobConn is sufficient.
	c := &oobConn{}
	for _, addr := range []net.Addr{nil, (*net.UDPAddr)(nil)} {
		n, err := c.WritePacket([]byte("foobar"), addr, nil, 0, protocol.ECNUnsupported)
		require.Error(t, err)
		require.Zero(t, n)
	}
}

func TestAppendECNMsgs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		append func([]byte, protocol.ECN) []byte
		level  int
		typ    int
	}{
		{"IPv4", appendIPv4ECNMsg, syscall.IPPROTO_IP, unix.IP_TOS},
		{"IPv6", appendIPv6ECNMsg, syscall.IPPROTO_IPV6, unix.IPV6_TCLASS},
	} {
		oob := tc.append(nil, protocol.ECNCE)
		require.NotEmpty(t, oob)
		hdr, body, _, err := unix.ParseOneSocketControlMessage(oob)
		require.NoError(t, err)
		require.Equal(t, tc.level, int(hdr.Level))
		require.Equal(t, tc.typ, int(hdr.Type))
		require.Equal(t, protocol.ECNCE.ToHeaderBits(), body[0])
	}
}

func TestMarshalSockaddrReuseClearsStaleBytes(t *testing.T) {
	var buf [28]byte
	// Seed with non-zero bytes to simulate reuse from a prior send.
	for i := range buf {
		buf[i] = 0xaa
	}

	v4 := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 443}
	n, err := marshalSockaddr(buf[:], v4, true)
	require.NoError(t, err)
	require.Equal(t, 16, n)
	require.Equal(t, []byte{192, 0, 2, 10}, buf[4:8])
	require.Equal(t, make([]byte, 8), buf[8:16], "sin_zero must be cleared on IPv4 reuse")

	// Reusing the same buffer for IPv6 must zero sin6_flowinfo (bytes 4..8),
	// which previously held the IPv4 address.
	v6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 8443}
	n, err = marshalSockaddr(buf[:], v6, false)
	require.NoError(t, err)
	require.Equal(t, 28, n)
	require.Equal(t, make([]byte, 4), buf[4:8], "sin6_flowinfo must be cleared after IPv4 reuse")
	require.Equal(t, []byte(v6.IP.To16()), buf[8:24])

	// Reusing again for IPv4 must clear sin_zero (bytes 8..16), which previously
	// held the first half of the IPv6 address.
	n, err = marshalSockaddr(buf[:], v4, true)
	require.NoError(t, err)
	require.Equal(t, 16, n)
	require.Equal(t, make([]byte, 8), buf[8:16], "sin_zero must be cleared after IPv6 reuse")
}
