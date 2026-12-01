//go:build darwin || freebsd || (linux && (386 || s390x))

package quic

import (
	"golang.org/x/net/ipv4"
)

// newOOBReadState picks the batched reader. These platforms have no recvmmsg
// (or its socketcall multiplexer), so reads go through x/net's ReadBatch: the
// conn's own when it brings one, otherwise x/net wrapping the conn.
func newOOBReadState(c OOBCapablePacketConn) oobReadState {
	if ibc, ok := c.(batchConn); ok {
		return newWrappedOOBRead(ibc)
	}
	return newWrappedOOBRead(ipv4.NewPacketConn(c))
}
