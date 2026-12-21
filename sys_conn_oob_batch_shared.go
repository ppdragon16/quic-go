// SPDX-License-Identifier: AGPL-3.0-only

package quic

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/daeuniverse/quic-go/internal/protocol"
)

// batchConn is the batch reader a conn can provide itself. When the conn passed
// to wrapConn implements it, that reader is used instead of reading the raw fd:
// a wrapper that transforms datagrams (hysteria2 obfuscation) has to see every
// packet, and the fd path would bypass it entirely.
type batchConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

// Contrary to what the naming suggests, the ipv{4,6}.Message is not dependent
// on the IP version. They're both just aliases for x/net/internal/socket.Message.
// This means we can use this struct to read from a socket that receives both
// IPv4 and IPv6 messages.
var _ ipv4.Message = ipv6.Message{}

// wrappedOOBRead is the batched reader used when the conn brings its own
// ReadBatch, either because the platform has no recvmmsg (where x/net wraps a
// plain conn) or because the conn transforms datagrams and must read them
// itself. Each datagram's address is allocated by the provider and recycled via
// the addr pool when the buffer is released.
type wrappedOOBRead struct {
	batchConn batchConn
	messages  []ipv4.Message
}

func newWrappedOOBRead(bc batchConn) *wrappedOOBRead {
	msgs := make([]ipv4.Message, batchSize)
	for i := range msgs {
		// preallocate the [][]byte
		msgs[i].Buffers = make([][]byte, 1)
	}
	r := &wrappedOOBRead{batchConn: bc, messages: msgs}
	for i := 0; i < batchSize; i++ {
		r.messages[i].OOB = make([]byte, oobBufferSize)
	}
	return r
}

func refillBatchBuffers(buffers *[batchSize]*packetBuffer, count int) {
	missing := 0
	for i := 0; i < count; i++ {
		if buffers[i] == nil {
			missing++
		}
	}
	if missing == 0 {
		return
	}
	if missing == count {
		getPacketBuffers(buffers[:count])
		return
	}
	var tmp [batchSize]*packetBuffer
	getPacketBuffers(tmp[:missing])
	k := 0
	for i := 0; i < count; i++ {
		if buffers[i] == nil {
			buffers[i] = tmp[k]
			k++
		}
	}
}

func (r *wrappedOOBRead) read(c *oobConn, refill int) (int, error) {
	r.messages = r.messages[:batchSize]
	// Replace any consumed or uninitialized slots in one batched pool pop so
	// the batch provider never sees nil buffers.
	refillBatchBuffers(&c.buffers, batchSize)
	for i := 0; i < batchSize; i++ {
		buffer := c.buffers[i]
		buffer.Data = buffer.Data[:protocol.MaxPacketBufferSize]
		r.messages[i].Buffers[0] = buffer.Data
	}
	n, err := r.batchConn.ReadBatch(r.messages, 0)
	if err != nil {
		return n, err
	}
	r.messages = r.messages[:n]
	return n, nil
}

func (r *wrappedOOBRead) datagram(c *oobConn, i int) (payload, oob []byte, addr *net.UDPAddr) {
	msg := r.messages[i]
	payload = msg.Buffers[0][:msg.N]
	oob = msg.OOB[:msg.NN]
	udpAddr, _ := msg.Addr.(*net.UDPAddr)
	return payload, oob, udpAddr
}
