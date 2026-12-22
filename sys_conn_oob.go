//go:build darwin || linux || freebsd

package quic

import (
	"encoding/binary"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
)

const (
	ecnMask       = 0x3
	oobBufferSize = 128
)

func inspectReadBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

func inspectWriteBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

func isECNDisabledUsingEnv() bool {
	disabled, err := strconv.ParseBool(os.Getenv("QUIC_GO_DISABLE_ECN"))
	return err == nil && disabled
}

// oobReadState is the platform-specific batched-receive machinery of an
// oobConn. It owns everything that differs between implementations: on Linux
// it is a direct recvmmsg loop that parses raw sockaddr bytes into a pooled
// *net.UDPAddr (no per-packet allocation), and elsewhere it is the x/net
// ReadBatch path.
type oobReadState interface {
	// read refills the `refill` most-recently-consumed buffer slots with fresh
	// packet buffers, issues one batched read, and returns the number of
	// datagrams received.
	read(c *oobConn, refill int) (int, error)
	// datagram returns the payload, received control-message bytes, and the
	// remote address of the i-th received datagram (0 <= i < n). It stores the
	// address on the packet buffer so it is recycled when the buffer is
	// released.
	datagram(c *oobConn, i int) (payload, oob []byte, addr *net.UDPAddr)
}

// oobSendThroughConn is implemented by a conn that rewrites outgoing datagrams
// and therefore must issue the send itself. quic-go otherwise marshals the
// address and calls sendmsg on the raw fd, which would put untouched payload on
// the wire. Only conns written for this hook implement it (see the hysteria2
// obfuscation wrapper), so plain sockets keep the zero-allocation path.
type oobSendThroughConn interface {
	OOBCapablePacketConn
	// OOBSendThrough is a marker: the conn sends through WriteMsgUDP.
	OOBSendThrough()
}

// OOBWrappingSupported tells wrappers that this build honours a conn's own
// ReadBatch and its oobSendThroughConn marker. A wrapper that transforms
// datagrams must not advertise OOBCapablePacketConn to a build without this:
// such a build would read and send on the raw fd, silently bypassing the
// transformation. Referencing it makes that dependency a compile-time one.
const OOBWrappingSupported = true

type oobConn struct {
	OOBCapablePacketConn
	rawConn syscall.RawConn

	readPos   uint8
	msgCount  int
	batchTime time.Time
	buffers   [batchSize]*packetBuffer
	read      oobReadState

	isSendThrough bool
	isIPv6Sock    bool
	cap           connCapabilities
}

var _ rawConn = &oobConn{}

func newConn(c OOBCapablePacketConn, supportsDF bool) (*oobConn, error) {
	rawConn, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var needsPacketInfo bool
	if udpAddr, ok := c.LocalAddr().(*net.UDPAddr); ok && udpAddr.IP.IsUnspecified() {
		needsPacketInfo = true
	}
	// We don't know if this a IPv4-only, IPv6-only or a IPv4-and-IPv6 connection.
	// Try enabling receiving of ECN and packet info for both IP versions.
	// We expect at least one of those syscalls to succeed.
	var errECNIPv4, errECNIPv6, errPIIPv4, errPIIPv6 error
	var isIPv6Sock bool
	if err := rawConn.Control(func(fd uintptr) {
		if sa, err := unix.Getsockname(int(fd)); err == nil {
			_, isIPv6Sock = sa.(*unix.SockaddrInet6)
		}
		errECNIPv4 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 1)
		errECNIPv6 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 1)

		if needsPacketInfo {
			errPIIPv4 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipv4PKTINFO, 1)
			errPIIPv6 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		}
	}); err != nil {
		return nil, err
	}
	switch {
	case errECNIPv4 == nil && errECNIPv6 == nil:
		utils.DefaultLogger.Debugf("Activating reading of ECN bits for IPv4 and IPv6.")
	case errECNIPv4 == nil && errECNIPv6 != nil:
		utils.DefaultLogger.Debugf("Activating reading of ECN bits for IPv4.")
	case errECNIPv4 != nil && errECNIPv6 == nil:
		utils.DefaultLogger.Debugf("Activating reading of ECN bits for IPv6.")
	case errECNIPv4 != nil && errECNIPv6 != nil:
		return nil, errors.New("activating ECN failed for both IPv4 and IPv6")
	}
	if needsPacketInfo {
		switch {
		case errPIIPv4 == nil && errPIIPv6 == nil:
			utils.DefaultLogger.Debugf("Activating reading of packet info for IPv4 and IPv6.")
		case errPIIPv4 == nil && errPIIPv6 != nil:
			utils.DefaultLogger.Debugf("Activating reading of packet info bits for IPv4.")
		case errPIIPv4 != nil && errPIIPv6 == nil:
			utils.DefaultLogger.Debugf("Activating reading of packet info bits for IPv6.")
		case errPIIPv4 != nil && errPIIPv6 != nil:
			return nil, errors.New("activating packet info failed for both IPv4 and IPv6")
		}
	}

	_, isSendThrough := c.(oobSendThroughConn)
	oobConn := &oobConn{
		OOBCapablePacketConn: c,
		rawConn:              rawConn,
		read:                 newOOBReadState(c),
		isSendThrough:        isSendThrough,
		isIPv6Sock:           isIPv6Sock,
		cap: connCapabilities{
			DF:  supportsDF,
			GSO: isGSOEnabled(rawConn),
			ECN: isECNEnabled(),
		},
	}
	return oobConn, nil
}

var invalidCmsgOnceV4, invalidCmsgOnceV6 sync.Once

func (c *oobConn) ReadPacket() (receivedPacket, error) {
	if int(c.readPos) == c.msgCount { // all messages read. Read the next batch of messages.
		n, err := c.read.read(c, int(c.readPos))
		if n == 0 || err != nil {
			// Reset cursor so the next read reuses the already-allocated buffers
			// in c.buffers instead of overwriting and leaking them.
			c.readPos = 0
			c.msgCount = 0
			return receivedPacket{}, err
		}
		c.batchTime = time.Now()
		c.msgCount = n
		c.readPos = 0
	}

	i := int(c.readPos)
	payload, oob, addr := c.read.datagram(c, i)
	buffer := c.buffers[i]
	c.buffers[i] = nil
	c.readPos++

	p := receivedPacket{
		remoteAddr: addr,
		rcvTime:    c.batchTime,
		data:       payload,
		buffer:     buffer,
	}
	if err := parsePacketOOB(&p, oob); err != nil {
		buffer.Release()
		return receivedPacket{}, err
	}
	return p, nil
}

// ReadPackets reads up to len(dst) packets from the current recvmmsg/ReadBatch
// batch (fetching a new batch if exhausted) and populates dst[:n].
func (c *oobConn) ReadPackets(dst []receivedPacket) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if int(c.readPos) == c.msgCount { // all messages read. Read the next batch of messages.
		n, err := c.read.read(c, int(c.readPos))
		if n == 0 || err != nil {
			// Reset cursor so the next read reuses the already-allocated buffers
			// in c.buffers instead of overwriting and leaking them.
			c.readPos = 0
			c.msgCount = 0
			return 0, err
		}
		c.batchTime = time.Now()
		c.msgCount = n
		c.readPos = 0
	}

	avail := c.msgCount - int(c.readPos)
	limit := min(avail, len(dst))
	count := 0
	for count < limit {
		i := int(c.readPos)
		payload, oob, addr := c.read.datagram(c, i)
		buffer := c.buffers[i]
		p := receivedPacket{
			remoteAddr: addr,
			rcvTime:    c.batchTime,
			data:       payload,
			buffer:     buffer,
		}
		if err := parsePacketOOB(&p, oob); err != nil {
			if count > 0 {
				// Deliver already-parsed packets first; the next call will
				// encounter index i at count == 0 and surface err cleanly.
				return count, nil
			}
			c.buffers[i] = nil
			c.readPos++
			buffer.Release()
			return 0, err
		}
		c.buffers[i] = nil
		c.readPos++
		dst[count] = p
		count++
	}
	return count, nil
}

func parsePacketOOB(p *receivedPacket, oob []byte) error {
	for len(oob) > 0 {
		hdr, body, remainder, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return err
		}
		if hdr.Level == unix.IPPROTO_IP {
			switch hdr.Type {
			case msgTypeIPTOS:
				if len(body) >= 1 {
					p.ecn = protocol.ParseECNHeaderBits(body[0] & ecnMask)
				}
			case ipv4PKTINFO:
				ip, ifIndex, ok := parseIPv4PktInfo(body)
				if ok {
					p.info.addr = ip
					p.info.ifIndex = ifIndex
				} else {
					invalidCmsgOnceV4.Do(func() {
						log.Printf("Received invalid IPv4 packet info control message: %+x. "+
							"This should never occur, please open a new issue and include details about the architecture.", body)
					})
				}
			}
		}
		if hdr.Level == unix.IPPROTO_IPV6 {
			switch hdr.Type {
			case unix.IPV6_TCLASS:
				if len(body) >= 4 {
					p.ecn = protocol.ParseECNHeaderBits(uint8(binary.NativeEndian.Uint32(body)) & ecnMask)
				} else if len(body) >= 1 {
					p.ecn = protocol.ParseECNHeaderBits(body[0] & ecnMask)
				}
			case unix.IPV6_PKTINFO:
				// struct in6_pktinfo {
				// 	struct in6_addr ipi6_addr;    /* src/dst IPv6 address */
				// 	unsigned int    ipi6_ifindex; /* send/recv interface index */
				// };
				if len(body) == 20 {
					p.info.addr = netip.AddrFrom16(*(*[16]byte)(body[:16])).Unmap()
					p.info.ifIndex = binary.NativeEndian.Uint32(body[16:])
				} else {
					invalidCmsgOnceV6.Do(func() {
						log.Printf("Received invalid IPv6 packet info control message: %+x. "+
							"This should never occur, please open a new issue and include details about the architecture.", body)
					})
				}
			}
		}
		oob = remainder
	}
	return nil
}

// releaseBuffers returns any parked batch receive buffers to the pool.
// Must only be called on the ReadPacket goroutine after it stops reading.
func (c *oobConn) releaseBuffers() {
	for i, buf := range c.buffers {
		if buf != nil {
			buf.Release()
			c.buffers[i] = nil
		}
	}
	c.readPos = 0
	c.msgCount = 0
}

// sendmsgOp carries the per-send state through the RawConn.Write callback
// without allocating a closure (or its captured locals) per packet. Instances
// are pooled; the pre-bound fn and the sockaddr buffer are reused, and the
// payload/oob slices are re-pointed on each use. WritePacket may be called
// concurrently from multiple connections' send loops, so the state lives in a
// pool rather than on the shared oobConn.
type sendmsgOp struct {
	p     []byte
	oob   []byte
	sa    []byte
	saBuf [28]byte
	salen int

	n   int
	err error

	fn func(uintptr) bool // pre-bound to o.run
}

func (o *sendmsgOp) run(fd uintptr) bool {
	for {
		o.n, o.err = sendmsgRaw(int(fd), o.p, o.oob, o.sa)
		if o.err == syscall.EINTR {
			continue
		}
		if o.err == syscall.EAGAIN || o.err == syscall.EWOULDBLOCK {
			return false
		}
		if o.err != nil {
			var serr *os.SyscallError
			if !errors.As(o.err, &serr) {
				o.err = &os.SyscallError{Syscall: "sendmsg", Err: o.err}
			}
		}
		return true
	}
}

var sendmsgOpPool = sync.Pool{
	New: func() any {
		o := &sendmsgOp{}
		o.fn = o.run
		return o
	},
}

func preMarshalSockaddr(udpAddr *net.UDPAddr, isIPv6Sock bool) (saBuf [28]byte, salen int, isIPv4 bool) {
	isIPv4 = udpAddr.IP.To4() != nil
	n, err := marshalSockaddrForSocket(saBuf[:], udpAddr, isIPv4, isIPv6Sock)
	if err == nil {
		salen = n
	}
	return saBuf, salen, isIPv4
}

func (c *oobConn) isIPv6Socket() bool {
	return c.isIPv6Sock
}

// writePacketRaw is the fast TX path used by sconn when the peer sockaddr has
// already been pre-marshaled in SetRemoteAddr and the caller owns an exclusive
// sendmsgOp (avoiding per-packet sendmsgOpPool, marshalSockaddr, and IP.To4()).
func (c *oobConn) writePacketRaw(b []byte, rem *resolvedRemote, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN, op *sendmsgOp) (int, error) {
	if rem == nil || rem.udpAddr == nil {
		return 0, errors.New("quic: oobConn.WritePacket: address is not a *net.UDPAddr")
	}

	oob := packetInfoOOB
	if gsoSize > 0 {
		if !c.cap.GSO {
			panic("GSO disabled")
		}
		if len(b) > int(gsoSize) {
			oob = appendUDPSegmentSizeMsg(oob, gsoSize)
		}
	}

	if ecn != protocol.ECNUnsupported {
		if !c.cap.ECN {
			panic("tried to send an ECN-marked packet although ECN is disabled")
		}
		if rem.isIPv4 {
			oob = appendIPv4ECNMsg(oob, ecn)
		} else {
			oob = appendIPv6ECNMsg(oob, ecn)
		}
	}

	if c.isSendThrough {
		n, _, err := c.OOBCapablePacketConn.WriteMsgUDP(b, oob, rem.udpAddr)
		return n, err
	}

	if rem.salen == 0 {
		var err error
		if op.salen, err = marshalSockaddrForSocket(op.saBuf[:], rem.udpAddr, rem.isIPv4, c.isIPv6Sock); err != nil {
			return 0, err
		}
		op.sa = op.saBuf[:op.salen]
	} else {
		op.sa = rem.saBuf[:rem.salen]
	}
	op.p = b
	op.oob = oob
	if op.fn == nil {
		op.fn = op.run
	}
	if err := c.rawConn.Write(op.fn); err != nil {
		op.p = nil
		op.oob = nil
		op.sa = nil
		op.n = 0
		op.err = nil
		return 0, err
	}
	n, serr := op.n, op.err
	op.p = nil
	op.oob = nil
	op.sa = nil
	op.n = 0
	op.err = nil
	return n, serr
}

// WritePacket writes a new packet.
func (c *oobConn) WritePacket(b []byte, addr net.Addr, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		// Reject both an untyped nil and a typed-nil (*net.UDPAddr)(nil):
		// the latter passes the type assertion but would panic in
		// udpAddr.IP.To4() below.
		return 0, errors.New("quic: oobConn.WritePacket: address is not a *net.UDPAddr")
	}
	isIPv4 := udpAddr.IP.To4() != nil

	oob := packetInfoOOB
	if gsoSize > 0 {
		if !c.capabilities().GSO {
			panic("GSO disabled")
		}
		// Only request UDP GSO when the payload will actually be segmented.
		// Some drivers/devices misbehave when UDP_SEGMENT is set for an
		// effectively single-segment send (segment_size >= payload length).
		if len(b) > int(gsoSize) {
			oob = appendUDPSegmentSizeMsg(oob, gsoSize)
		}
	}

	if ecn != protocol.ECNUnsupported {
		if !c.capabilities().ECN {
			panic("tried to send an ECN-marked packet although ECN is disabled")
		}
		if isIPv4 {
			oob = appendIPv4ECNMsg(oob, ecn)
		} else {
			oob = appendIPv6ECNMsg(oob, ecn)
		}
	}

	if c.isSendThrough {
		// The conn transforms datagrams (obfuscation): it owns the send. n
		// counts the plaintext bytes, matching what the raw path returns.
		n, _, err := c.OOBCapablePacketConn.WriteMsgUDP(b, oob, udpAddr)
		return n, err
	}

	// Marshal the remote address into a raw sockaddr. Using a pooled op avoids
	// the per-send syscall.Sockaddr allocation that net.UDPConn.WriteMsgUDP
	// performs via net.ipToSockaddr, and the per-send closure allocation of a
	// RawConn.Write callback.
	op := sendmsgOpPool.Get().(*sendmsgOp)
	op.p = b
	op.oob = oob
	var err error
	if op.salen, err = marshalSockaddrForSocket(op.saBuf[:], udpAddr, isIPv4, c.isIPv6Sock); err != nil {
		op.p = nil
		op.oob = nil
		sendmsgOpPool.Put(op)
		return 0, err
	}
	op.sa = op.saBuf[:op.salen]
	if err = c.rawConn.Write(op.fn); err != nil {
		op.p = nil
		op.oob = nil
		op.sa = nil
		op.n = 0
		op.err = nil
		sendmsgOpPool.Put(op)
		return 0, err
	}
	n, serr := op.n, op.err
	op.p = nil
	op.oob = nil
	op.sa = nil
	op.n = 0
	op.err = nil
	sendmsgOpPool.Put(op)
	return n, serr
}

const hasSockaddrLen = runtime.GOOS == "darwin" || runtime.GOOS == "freebsd"

func putSockaddrHeader(buf []byte, saLen, family uint8) {
	if hasSockaddrLen {
		buf[0] = saLen
		buf[1] = family
		return
	}
	binary.NativeEndian.PutUint16(buf[0:2], uint16(family))
}

// marshalSockaddr marshals addr into buf as a raw sockaddr (sockaddr_in for
// IPv4, sockaddr_in6 for IPv6) and returns the number of bytes written.
func marshalSockaddr(buf []byte, addr *net.UDPAddr, isIPv4 bool) (int, error) {
	return marshalSockaddrForSocket(buf, addr, isIPv4, false)
}

// marshalSockaddrForSocket marshals addr into buf for a socket whose address
// family is AF_INET6 (isIPv6Sock == true) or AF_INET (isIPv6Sock == false).
// On AF_INET6 dual-stack sockets, IPv4 destinations are encoded as 28-byte
// IPv4-mapped sockaddr_in6 (::ffff:a.b.c.d), which is required by macOS/FreeBSD
// and supported by Linux.
func marshalSockaddrForSocket(buf []byte, addr *net.UDPAddr, isIPv4, isIPv6Sock bool) (int, error) {
	if addr.Port < 0 || addr.Port > 0xFFFF {
		return 0, errors.New("quic: invalid UDP port")
	}
	if isIPv4 {
		ip4 := addr.IP.To4()
		if ip4 == nil {
			return 0, errors.New("quic: invalid IPv4 address")
		}
		if isIPv6Sock {
			// sockaddr_in6 with IPv4-mapped address ::ffff:a.b.c.d.
			putSockaddrHeader(buf[0:2], 28, syscall.AF_INET6)
			binary.BigEndian.PutUint16(buf[2:4], uint16(addr.Port))
			clear(buf[4:18]) // flowinfo (4B) + 10 zero bytes of ::ffff:0:0/96
			buf[18] = 0xff
			buf[19] = 0xff
			copy(buf[20:24], ip4)
			clear(buf[24:28]) // scope_id
			return 28, nil
		}
		// sockaddr_in: family + port + addr + 8 bytes of zero padding.
		putSockaddrHeader(buf[0:2], 16, syscall.AF_INET)
		binary.BigEndian.PutUint16(buf[2:4], uint16(addr.Port))
		copy(buf[4:8], ip4)
		clear(buf[8:16])
		return 16, nil
	}
	ip6 := addr.IP.To16()
	if ip6 == nil {
		return 0, errors.New("quic: invalid IP address")
	}
	var zoneID uint32
	if addr.Zone != "" {
		if ifi, err := net.InterfaceByName(addr.Zone); err == nil {
			zoneID = uint32(ifi.Index)
		} else if idx, perr := strconv.ParseUint(addr.Zone, 10, 32); perr == nil {
			zoneID = uint32(idx)
		} else {
			return 0, err
		}
	}
	// sockaddr_in6: family + port + flowinfo + addr + scope_id.
	putSockaddrHeader(buf[0:2], 28, syscall.AF_INET6)
	binary.BigEndian.PutUint16(buf[2:4], uint16(addr.Port))
	clear(buf[4:8]) // flowinfo must be zeroed when reusing a buffer from IPv4
	copy(buf[8:24], ip6)
	binary.NativeEndian.PutUint32(buf[24:28], zoneID)
	return 28, nil
}

func (c *oobConn) capabilities() connCapabilities {
	return c.cap
}

type packetInfo struct {
	addr    netip.Addr
	ifIndex uint32
}

func (info *packetInfo) OOB() []byte {
	if info == nil {
		return nil
	}
	if info.addr.Is4() {
		ip := info.addr.As4()
		// struct in_pktinfo {
		// 	unsigned int   ipi_ifindex;  /* Interface index */
		// 	struct in_addr ipi_spec_dst; /* Local address */
		// 	struct in_addr ipi_addr;     /* Header Destination address */
		// };
		cm := ipv4.ControlMessage{
			Src:     ip[:],
			IfIndex: int(info.ifIndex),
		}
		return cm.Marshal()
	} else if info.addr.Is6() {
		ip := info.addr.As16()
		// struct in6_pktinfo {
		// 	struct in6_addr ipi6_addr;    /* src/dst IPv6 address */
		// 	unsigned int    ipi6_ifindex; /* send/recv interface index */
		// };
		cm := ipv6.ControlMessage{
			Src:     ip[:],
			IfIndex: int(info.ifIndex),
		}
		return cm.Marshal()
	}
	return nil
}

// appendCmsgSpace appends unix.CmsgSpace(dataLen) zero bytes to b, avoiding the
// intermediate make([]byte, ...) allocation of the naive append idiom when b
// has spare capacity. It falls back to append+make only when b must grow.
func appendCmsgSpace(b []byte, dataLen int) []byte {
	n := unix.CmsgSpace(dataLen)
	if cap(b)-len(b) < n {
		return append(b, make([]byte, n)...)
	}
	start := len(b)
	b = b[:start+n]
	clear(b[start:])
	return b
}

func appendIPv4ECNMsg(b []byte, val protocol.ECN) []byte {
	startLen := len(b)
	b = appendCmsgSpace(b, ecnIPv4DataLen)
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[startLen]))
	h.Level = syscall.IPPROTO_IP
	h.Type = unix.IP_TOS
	h.SetLen(unix.CmsgLen(ecnIPv4DataLen))

	// UnixRights uses the private `data` method, but I *think* this achieves the same goal.
	offset := startLen + unix.CmsgSpace(0)
	b[offset] = val.ToHeaderBits()
	return b
}

func appendIPv6ECNMsg(b []byte, val protocol.ECN) []byte {
	startLen := len(b)
	const dataLen = 4
	b = appendCmsgSpace(b, dataLen)
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[startLen]))
	h.Level = syscall.IPPROTO_IPV6
	h.Type = unix.IPV6_TCLASS
	h.SetLen(unix.CmsgLen(dataLen))

	// UnixRights uses the private `data` method, but I *think* this achieves the same goal.
	offset := startLen + unix.CmsgSpace(0)
	binary.NativeEndian.PutUint32(b[offset:offset+dataLen], uint32(val.ToHeaderBits()))
	return b
}
