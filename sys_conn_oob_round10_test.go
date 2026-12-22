//go:build darwin || linux || freebsd

package quic

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMarshalSockaddrForIPv6DualStackSocket(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 42), Port: 4433}

	// IPv4 socket -> 16-byte sockaddr_in.
	var buf4 [28]byte
	n4, err := marshalSockaddrForSocket(buf4[:], addr, true, false)
	require.NoError(t, err)
	require.Equal(t, 16, n4)
	require.Equal(t, uint16(4433), binary.BigEndian.Uint16(buf4[2:4]))
	require.Equal(t, []byte{192, 0, 2, 42}, buf4[4:8])

	// IPv6 dual-stack socket -> 28-byte IPv4-mapped sockaddr_in6 (::ffff:192.0.2.42).
	var buf6 [28]byte
	// Pre-fill with garbage to ensure flowinfo, prefix zeros, and scope_id are cleared.
	for i := range buf6 {
		buf6[i] = 0xAA
	}
	n6, err := marshalSockaddrForSocket(buf6[:], addr, true, true)
	require.NoError(t, err)
	require.Equal(t, 28, n6)
	if hasSockaddrLen {
		require.Equal(t, uint8(28), buf6[0])
		require.Equal(t, uint8(syscall.AF_INET6), buf6[1])
	} else {
		require.Equal(t, uint16(syscall.AF_INET6), binary.NativeEndian.Uint16(buf6[0:2]))
	}
	require.Equal(t, uint16(4433), binary.BigEndian.Uint16(buf6[2:4]))
	require.Equal(t, make([]byte, 14), buf6[4:18])
	require.Equal(t, []byte{0xff, 0xff, 192, 0, 2, 42}, buf6[18:24])
	require.Equal(t, make([]byte, 4), buf6[24:28])
}
