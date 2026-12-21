//go:build linux && !386 && !s390x

package quic

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/daeuniverse/quic-go/internal/protocol"
)

// sockaddrBufSize is the per-datagram buffer reserved for the raw sockaddr
// written by recvmmsg. 28 bytes (sockaddr_in6) is the maximum for UDP, but a
// larger buffer is harmless and guards against any other address family the
// kernel might report.
const sockaddrBufSize = 128

// mmsghdr mirrors the kernel's struct mmsghdr: a struct msghdr followed by a
// msg_len. We reuse unix.Msghdr (already correct per-arch, including its
// padding) and rely on Go's own trailing padding to match the C layout, which
// holds on both 32- and 64-bit: struct mmsghdr == struct msghdr + uint32.
type mmsghdr struct {
	Hdr unix.Msghdr
	Len uint32
}

func recvmmsg(fd int, hs []mmsghdr, flags int) (int, error) {
	n, _, errno := syscall.Syscall6(
		syscall.SYS_RECVMMSG, uintptr(fd), uintptr(unsafe.Pointer(&hs[0])),
		uintptr(len(hs)), uintptr(flags), 0, 0)
	if errno != 0 {
		return int(n), errno
	}
	return int(n), nil
}

// linuxOOBRead is the recvmmsg-based batched reader. Unlike the x/net
// ReadBatch path, it never allocates a *net.UDPAddr per datagram: the raw
// sockaddr bytes are parsed straight into the owning packetBuffer's inline
// udpAddr/ipBuf (see parseSockaddrInto).
type linuxOOBRead struct {
	hs        [batchSize]mmsghdr
	iovs      [batchSize]unix.Iovec
	sockaddrs [batchSize][sockaddrBufSize]byte
	oob       [batchSize][oobBufferSize]byte

	initialized bool

	// recvN/recvErr hold the result of the last recvmmsg syscall, and recvFn
	// is the pre-bound callback passed to RawConn.Read, so no closure (and no
	// captured locals) is allocated per batch. The receiver is single-goroutine
	// (the transport's read loop), so these fields need no synchronization.
	recvN   int
	recvErr error
	recvFn  func(uintptr) bool
}

func (r *linuxOOBRead) recv(fd uintptr) bool {
	for {
		r.recvN, r.recvErr = recvmmsg(int(fd), r.hs[:], 0)
		if r.recvErr == syscall.EINTR {
			continue
		}
		return r.recvErr != syscall.EAGAIN && r.recvErr != syscall.EWOULDBLOCK
	}
}

// newOOBReadState picks the batched reader. A conn that brings its own
// ReadBatch is read through it: a wrapper that transforms datagrams
// (hysteria2 obfuscation) has to see every packet, and recvmmsg on the raw fd
// behind SyscallConn would bypass it, handing QUIC data it cannot authenticate.
// Everything else keeps the zero-allocation recvmmsg path below.
func newOOBReadState(c OOBCapablePacketConn) oobReadState {
	if bc, ok := c.(batchConn); ok {
		return newWrappedOOBRead(bc)
	}
	r := &linuxOOBRead{}
	r.recvFn = r.recv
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

func (r *linuxOOBRead) read(c *oobConn, refill int) (int, error) {
	if !r.initialized {
		refillBatchBuffers(&c.buffers, batchSize)
		for i := 0; i < batchSize; i++ {
			buffer := c.buffers[i]
			buffer.Data = buffer.Data[:protocol.MaxPacketBufferSize]
			hdr := &r.hs[i].Hdr
			hdr.Name = &r.sockaddrs[i][0]
			hdr.Namelen = sockaddrBufSize
			hdr.Iov = &r.iovs[i]
			hdr.SetIovlen(1)
			r.iovs[i].Base = &buffer.Data[0]
			r.iovs[i].SetLen(protocol.MaxPacketBufferSize)
			hdr.Control = &r.oob[i][0]
			hdr.SetControllen(len(r.oob[i]))
			hdr.Flags = 0
			r.hs[i].Len = 0
		}
		r.initialized = true
	} else {
		// Only slots 0..refill-1 were filled by the previous recvmmsg and
		// consumed by ReadPacket; remaining slots still hold pristine buffers
		// and intact mmsghdr metadata.
		refillBatchBuffers(&c.buffers, refill)
		for i := 0; i < refill; i++ {
			buffer := c.buffers[i]
			buffer.Data = buffer.Data[:protocol.MaxPacketBufferSize]
			hdr := &r.hs[i].Hdr
			hdr.Namelen = sockaddrBufSize
			r.iovs[i].Base = &buffer.Data[0]
			hdr.SetControllen(len(r.oob[i]))
			hdr.Flags = 0
			r.hs[i].Len = 0
		}
	}

	err := c.rawConn.Read(r.recvFn)
	if err != nil {
		if r.recvN > 0 {
			r.initialized = false
		}
		return r.recvN, err
	}
	if r.recvErr != nil {
		if r.recvN > 0 {
			r.initialized = false
		}
		return r.recvN, r.recvErr
	}
	return r.recvN, nil
}

func (r *linuxOOBRead) datagram(c *oobConn, i int) (payload, oob []byte, addr *net.UDPAddr) {
	hdr := &r.hs[i].Hdr
	buffer := c.buffers[i]
	payload = buffer.Data[:r.hs[i].Len]
	oob = r.oob[i][:hdr.Controllen]
	addr = parseSockaddrInto(buffer, r.sockaddrs[i][:hdr.Namelen])
	return
}

// parseSockaddrInto parses a raw sockaddr (as returned by recvmmsg) directly
// into buf's embedded udpAddr/ipBuf without any allocation or pool lookup.
func parseSockaddrInto(buf *packetBuffer, sa []byte) *net.UDPAddr {
	if len(sa) < 2 {
		buf.udpAddr = net.UDPAddr{IP: buf.ipBuf[:0]}
		return &buf.udpAddr
	}
	switch binary.NativeEndian.Uint16(sa[:2]) {
	case syscall.AF_INET:
		if len(sa) < 8 {
			buf.udpAddr = net.UDPAddr{IP: buf.ipBuf[:0]}
			return &buf.udpAddr
		}
		copy(buf.ipBuf[:4], sa[4:8])
		buf.udpAddr.IP = buf.ipBuf[:4]
		buf.udpAddr.Port = int(binary.BigEndian.Uint16(sa[2:4]))
		buf.udpAddr.Zone = ""
		return &buf.udpAddr
	case syscall.AF_INET6:
		if len(sa) < 28 {
			buf.udpAddr = net.UDPAddr{IP: buf.ipBuf[:0]}
			return &buf.udpAddr
		}
		copy(buf.ipBuf[:16], sa[8:24])
		buf.udpAddr.IP = buf.ipBuf[:16]
		buf.udpAddr.Port = int(binary.BigEndian.Uint16(sa[2:4]))
		buf.udpAddr.Zone = ""
		if scope := binary.NativeEndian.Uint32(sa[24:28]); scope > 0 {
			if ifi, err := net.InterfaceByIndex(int(scope)); err == nil {
				buf.udpAddr.Zone = ifi.Name
			}
		}
		return &buf.udpAddr
	default:
		buf.udpAddr = net.UDPAddr{IP: buf.ipBuf[:0]}
		return &buf.udpAddr
	}
}
