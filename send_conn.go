package quic

import (
	"bytes"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
)

// A sendConn allows sending using a simple Write() on a non-connected packet conn.
type sendConn interface {
	Write(b []byte, gsoSize uint16, ecn protocol.ECN) error
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	SetRemoteAddr(net.Addr)

	capabilities() connCapabilities
}

// resolvedRemote holds an owned copy of the peer address together with its
// pre-marshaled raw sockaddr so the TX hot path skips marshalSockaddr and
// IP.To4() on every packet. Instances are immutable once published.
type resolvedRemote struct {
	addr          net.Addr
	udpAddr       *net.UDPAddr
	key           netip.AddrPort
	hasKey        bool
	saBuf         [28]byte
	salen         int
	isIPv4        bool
	info          packetInfo
	packetInfoOOB []byte
	localAddr     net.Addr
}

func (r *resolvedRemote) oob() []byte {
	if r != nil {
		return r.packetInfoOOB
	}
	return nil
}

type rawSockaddrWriter interface {
	writePacketRaw(b []byte, rem *resolvedRemote, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN, op *sendmsgOp) (int, error)
	isIPv6Socket() bool
}

type rawBatchWriter interface {
	canWriteBatch() bool
	writePacketsRaw(entries []queueEntry, rem *resolvedRemote, packetInfoOOB []byte, op *sendmmsgOp) (int, error)
}

type sconn struct {
	rawConn
	rawWriter   rawSockaddrWriter
	batchWriter rawBatchWriter

	localAddr net.Addr
	remote    atomic.Pointer[resolvedRemote]

	logger utils.Logger

	// If GSO enabled, and we receive a GSO error for this remote address, GSO is disabled.
	// Stored from the sendQueue goroutine (Write) and read from the
	// connection's run loop and application goroutines (capabilities),
	// so it must be atomic (quic-go#4228). The check-then-batch race this
	// leaves open is benign by design: a GSO batch composed concurrently
	// with the flip is still drained packet-by-packet by the fallback in
	// Write; the flag only disables future batching.
	gotGSOError atomic.Bool
	// Used to catch the error sometimes returned by the first sendmsg call on Linux,
	// see https://github.com/golang/go/issues/63322.
	// Only accessed from the sendQueue goroutine: every packet write goes
	// through sendQueue.Run, so no synchronization is required.
	wroteFirstPacket bool
	// Exclusive sendmsgOp and sendmmsgOp owned by the single sendQueue.Run goroutine.
	sendOp      sendmsgOp
	sendBatchOp sendmmsgOp
}

var _ sendConn = &sconn{}

func buildPacketInfoOOB(info packetInfo) []byte {
	oob := info.OOB()
	// increase oob slice capacity, so we can add the UDP_SEGMENT and ECN control messages without allocating
	l := len(oob)
	return append(oob, make([]byte, 64)...)[:l]
}

func resolveLocalAddr(base net.Addr, info packetInfo) net.Addr {
	if info.addr.IsValid() {
		if udpAddr, ok := base.(*net.UDPAddr); ok {
			addrCopy := *udpAddr
			addrCopy.IP = info.addr.AsSlice()
			return &addrCopy
		}
	}
	return base
}

func newSendConn(c rawConn, remote net.Addr, info packetInfo, logger utils.Logger) *sconn {
	rw, _ := c.(rawSockaddrWriter)
	var bw rawBatchWriter
	if b, ok := c.(rawBatchWriter); ok && b.canWriteBatch() {
		bw = b
	}
	sc := &sconn{
		rawConn:     c,
		rawWriter:   rw,
		batchWriter: bw,
		localAddr:   c.LocalAddr(),
		logger:      logger,
	}
	if remote != nil {
		sc.setRemotePath(remote, info)
	} else {
		sc.remote.Store(&resolvedRemote{
			info:          info,
			packetInfoOOB: buildPacketInfoOOB(info),
			localAddr:     resolveLocalAddr(sc.localAddr, info),
		})
	}
	return sc
}

func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	rem := c.remote.Load()
	oob := rem.oob()
	// Route through the lowercase wrapper: it catches the spurious EPERM
	// sometimes returned by the very first sendmsg call on Linux
	// (golang/go#63322) and retries once. Calling WritePacket directly
	// turned that workaround into dead code.
	err := c.writePacket(p, rem, oob, gsoSize, ecn)
	if err != nil && gsoSize > 0 && len(p) > int(gsoSize) && isGSOError(err) {
		// disable GSO for future calls
		c.gotGSOError.Store(true)
		if c.logger.Debug() {
			var addr net.Addr
			if rem != nil {
				addr = rem.addr
			}
			c.logger.Debugf("GSO failed when sending to %s", addr)
		}
		// send out the packets one by one
		for len(p) > 0 {
			l := len(p)
			if l > int(gsoSize) {
				l = int(gsoSize)
			}
			if _, err := c.writeOne(p[:l], rem, oob, 0, ecn); err != nil {
				return err
			}
			p = p[l:]
		}
		return nil
	}
	return err
}

func (c *sconn) canWriteBatch() bool {
	return c.batchWriter != nil
}

func (c *sconn) writeSplitGSO(p []byte, rem *resolvedRemote, gsoSize uint16, ecn protocol.ECN) error {
	oob := rem.oob()
	if gsoSize == 0 {
		_, err := c.writeOne(p, rem, oob, 0, ecn)
		return err
	}
	for len(p) > 0 {
		l := len(p)
		if l > int(gsoSize) {
			l = int(gsoSize)
		}
		if _, err := c.writeOne(p[:l], rem, oob, 0, ecn); err != nil {
			return err
		}
		p = p[l:]
	}
	return nil
}

// WriteBatch transmits multiple queued packets in a single sendmmsg syscall on
// Linux, handling partial sends, EMSGSIZE (MTU probe), and GSO fallback cleanly.
func (c *sconn) WriteBatch(entries []queueEntry) error {
	if len(entries) == 0 {
		return nil
	}
	i := 0
	if !c.wroteFirstPacket {
		if err := c.Write(entries[0].buf.Data, entries[0].gsoSize, entries[0].ecn); err != nil && !isSendMsgSizeErr(err) {
			return err
		}
		i = 1
		if i == len(entries) {
			return nil
		}
	}
	rem := c.remote.Load()
	if c.gotGSOError.Load() {
		for _, e := range entries[i:] {
			if e.gsoSize > 0 {
				for ; i < len(entries); i++ {
					if err := c.writeSplitGSO(entries[i].buf.Data, rem, entries[i].gsoSize, entries[i].ecn); err != nil && !isSendMsgSizeErr(err) {
						return err
					}
				}
				return nil
			}
		}
	}
	for i < len(entries) {
		if len(entries)-i == 1 {
			if err := c.Write(entries[i].buf.Data, entries[i].gsoSize, entries[i].ecn); err != nil && !isSendMsgSizeErr(err) {
				return err
			}
			return nil
		}
		sent, err := c.batchWriter.writePacketsRaw(entries[i:], rem, rem.oob(), &c.sendBatchOp)
		i += sent
		if err == nil {
			if i >= len(entries) || sent == 0 {
				return nil
			}
			continue
		}
		if isSendMsgSizeErr(err) {
			// Skip oversized datagram (e.g. Path MTU probe) and continue with remaining entries.
			i++
			continue
		}
		if i < len(entries) && entries[i].gsoSize > 0 && len(entries[i].buf.Data) > int(entries[i].gsoSize) && isGSOError(err) {
			c.gotGSOError.Store(true)
			if c.logger.Debug() {
				var addr net.Addr
				if rem != nil {
					addr = rem.addr
				}
				c.logger.Debugf("GSO failed when sending to %s", addr)
			}
			for ; i < len(entries); i++ {
				if werr := c.writeSplitGSO(entries[i].buf.Data, rem, entries[i].gsoSize, entries[i].ecn); werr != nil && !isSendMsgSizeErr(werr) {
					return werr
				}
			}
			return nil
		}
		return err
	}
	return nil
}

func (c *sconn) writeOne(p []byte, rem *resolvedRemote, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	if c.rawWriter != nil {
		return c.rawWriter.writePacketRaw(p, rem, oob, gsoSize, ecn, &c.sendOp)
	}
	var addr net.Addr
	if rem != nil {
		addr = rem.addr
	}
	return c.WritePacket(p, addr, oob, gsoSize, ecn)
}

func (c *sconn) writePacket(p []byte, rem *resolvedRemote, oob []byte, gsoSize uint16, ecn protocol.ECN) error {
	_, err := c.writeOne(p, rem, oob, gsoSize, ecn)
	if err != nil && !c.wroteFirstPacket && isPermissionError(err) {
		_, err = c.writeOne(p, rem, oob, gsoSize, ecn)
	}
	c.wroteFirstPacket = true
	return err
}

func (c *sconn) capabilities() connCapabilities {
	capabilities := c.rawConn.capabilities()
	if capabilities.GSO {
		capabilities.GSO = !c.gotGSOError.Load()
	}
	return capabilities
}

func (c *sconn) RemoteAddr() net.Addr {
	if rem := c.remote.Load(); rem != nil {
		return rem.addr
	}
	// A send conn created without a remote (e.g. Transport.Dial logs it before
	// the first packet set the peer) has none.
	return nil
}
func (c *sconn) LocalAddr() net.Addr {
	if rem := c.remote.Load(); rem != nil && rem.localAddr != nil {
		return rem.localAddr
	}
	return c.localAddr
}

// SetRemoteAddr publishes addr as the connection's remote address.
//
// The address is copied on the way in: the receive path hands out packetBuffer
// embedded *net.UDPAddr values whose backing array later packets reuse, while
// every reader of RemoteAddr() (the send path marshalling the destination
// sockaddr, the address token generator at handshake completion, http3's
// request remote address) outlives that packet's buffer release. Reading the
// pooled value through this field was a data race and could send to a
// rewritten address.
//
// The copy is skipped while the peer address is unchanged, so the steady state
// (one peer per connection) stays allocation-free.
func (c *sconn) SetRemoteAddr(addr net.Addr) {
	if addr == nil {
		return
	}
	var info packetInfo
	if prev := c.remote.Load(); prev != nil && prev.info.addr.IsValid() {
		info = prev.info
		if udpAddr, ok := addr.(*net.UDPAddr); ok && udpAddr != nil {
			newIsV4 := udpAddr.IP.To4() != nil
			prevIsV4 := prev.info.addr.Is4() || prev.info.addr.Is4In6()
			if newIsV4 != prevIsV4 {
				info = packetInfo{}
			}
		}
	}
	c.setRemotePath(addr, info)
}

func (c *sconn) setRemotePath(addr net.Addr, info packetInfo) {
	if addr == nil {
		return
	}
	prev := c.remote.Load()
	if prev != nil && prev.info == info {
		if prev.udpAddr != nil {
			if udpAddr, ok := addr.(*net.UDPAddr); ok && udpAddr != nil &&
				udpAddr.Port == prev.udpAddr.Port &&
				udpAddr.Zone == prev.udpAddr.Zone &&
				bytes.Equal(udpAddr.IP, prev.udpAddr.IP) {
				return
			}
		}
		if key, comparable := addrPortKey(addr); comparable && prev.hasKey && prev.key == key {
			return
		}
	}
	key, comparable := addrPortKey(addr)
	owned := ownedNetAddr(addr)
	rem := &resolvedRemote{
		addr:          owned,
		key:           key,
		hasKey:        comparable,
		info:          info,
		packetInfoOOB: buildPacketInfoOOB(info),
		localAddr:     resolveLocalAddr(c.localAddr, info),
	}
	if udpAddr, ok := owned.(*net.UDPAddr); ok && udpAddr != nil {
		rem.udpAddr = udpAddr
		isIPv6Sock := c.rawWriter != nil && c.rawWriter.isIPv6Socket()
		rem.saBuf, rem.salen, rem.isIPv4 = preMarshalSockaddr(udpAddr, isIPv6Sock)
	}
	c.remote.Store(rem)
}

// addrPortKey extracts a comparable key from a net.Addr. Addresses with a zone
// (link-local IPv6) are not comparable by this key and always take the copying
// path.
func addrPortKey(addr net.Addr) (netip.AddrPort, bool) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil || udpAddr.Zone != "" {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(udpAddr.IP)
	if !ok || udpAddr.Port < 0 || udpAddr.Port > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(udpAddr.Port)), true
}

// ownedNetAddr returns addr with backing storage owned by the caller.
func ownedNetAddr(addr net.Addr) net.Addr {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return addr
	}
	cp := *udpAddr
	cp.IP = slices.Clone(udpAddr.IP)
	return &cp
}
