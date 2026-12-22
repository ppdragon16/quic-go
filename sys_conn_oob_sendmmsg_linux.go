//go:build linux && !386 && !s390x

package quic

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/daeuniverse/quic-go/internal/protocol"
)

func sendmmsgRaw(fd int, hs []mmsghdr, flags int) (int, error) {
	n, _, errno := syscall.Syscall6(
		unix.SYS_SENDMMSG,
		uintptr(fd),
		uintptr(unsafe.Pointer(&hs[0])),
		uintptr(len(hs)),
		uintptr(flags),
		0, 0,
	)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

// sendmmsgOp holds exclusive per-connection batch TX state owned by the single
// sendQueue.Run goroutine, avoiding per-batch heap allocations for mmsghdr,
// iovec, and per-message control buffers.
type sendmmsgOp struct {
	hs    [sendQueueCapacity]mmsghdr
	iovs  [sendQueueCapacity]unix.Iovec
	oob   [sendQueueCapacity][oobBufferSize]byte
	saBuf [28]byte

	sent  int
	total int
	err   error

	fn func(uintptr) bool
}

func (o *sendmmsgOp) run(fd uintptr) bool {
	for o.sent < o.total {
		n, err := sendmmsgRaw(int(fd), o.hs[o.sent:o.total], 0)
		if n > 0 {
			o.sent += n
			continue
		}
		if err == syscall.EINTR {
			continue
		}
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			return false
		}
		if err != nil {
			var serr *os.SyscallError
			if !errors.As(err, &serr) {
				err = &os.SyscallError{Syscall: "sendmmsg", Err: err}
			}
			o.err = err
		}
		return true
	}
	return true
}

func (c *oobConn) canWriteBatch() bool {
	return !c.isSendThrough
}

// writePacketsRaw transmits up to sendQueueCapacity packets to rem using
// SYS_SENDMMSG, reusing rem.saBuf and looping on partial returns / EAGAIN.
// It returns the number of entries transmitted before completion or error.
func (c *oobConn) writePacketsRaw(entries []queueEntry, rem *resolvedRemote, packetInfoOOB []byte, op *sendmmsgOp) (int, error) {
	if rem == nil || rem.udpAddr == nil {
		return 0, errors.New("quic: oobConn.WritePacket: address is not a *net.UDPAddr")
	}
	if len(entries) == 0 {
		return 0, nil
	}
	if len(entries) > sendQueueCapacity {
		entries = entries[:sendQueueCapacity]
	}

	var sa []byte
	if rem.salen == 0 {
		salen, err := marshalSockaddrForSocket(op.saBuf[:], rem.udpAddr, rem.isIPv4, c.isIPv6Sock)
		if err != nil {
			return 0, err
		}
		sa = op.saBuf[:salen]
	} else {
		sa = rem.saBuf[:rem.salen]
	}

	var heapOOBs [][]byte
	for i := range entries {
		e := entries[i]
		b := e.buf.Data

		needGSO := e.gsoSize > 0
		if needGSO && !c.cap.GSO {
			panic("GSO disabled")
		}
		needGSO = needGSO && len(b) > int(e.gsoSize)

		needECN := e.ecn != protocol.ECNUnsupported
		if needECN && !c.cap.ECN {
			panic("tried to send an ECN-marked packet although ECN is disabled")
		}

		var oob []byte
		if len(packetInfoOOB) > 0 || needGSO || needECN {
			if len(packetInfoOOB) <= len(op.oob[i]) {
				oob = op.oob[i][:len(packetInfoOOB)]
				copy(oob, packetInfoOOB)
			} else {
				oob = append([]byte(nil), packetInfoOOB...)
			}
			if needGSO {
				oob = appendUDPSegmentSizeMsg(oob, e.gsoSize)
			}
			if needECN {
				if rem.isIPv4 {
					oob = appendIPv4ECNMsg(oob, e.ecn)
				} else {
					oob = appendIPv6ECNMsg(oob, e.ecn)
				}
			}
			// If oob outgrew op.oob[i], keep the heap slice alive across the syscall.
			if len(oob) > 0 && &oob[0] != &op.oob[i][0] {
				heapOOBs = append(heapOOBs, oob)
			}
		}

		hdr := &op.hs[i].Hdr
		if len(sa) > 0 {
			hdr.Name = &sa[0]
			hdr.Namelen = uint32(len(sa))
		} else {
			hdr.Name = nil
			hdr.Namelen = 0
		}
		if len(b) > 0 {
			op.iovs[i].Base = &b[0]
			op.iovs[i].SetLen(len(b))
			hdr.Iov = &op.iovs[i]
			hdr.SetIovlen(1)
		} else {
			op.iovs[i] = unix.Iovec{}
			hdr.Iov = nil
			hdr.SetIovlen(0)
		}
		if len(oob) > 0 {
			hdr.Control = &oob[0]
			hdr.SetControllen(len(oob))
		} else {
			hdr.Control = nil
			hdr.SetControllen(0)
		}
		hdr.Flags = 0
		op.hs[i].Len = 0
	}

	op.sent = 0
	op.total = len(entries)
	op.err = nil
	if op.fn == nil {
		op.fn = op.run
	}

	err := c.rawConn.Write(op.fn)
	runtime.KeepAlive(entries)
	runtime.KeepAlive(rem)
	runtime.KeepAlive(heapOOBs)

	sent, serr := op.sent, op.err
	clear(op.hs[:len(entries)])
	clear(op.iovs[:len(entries)])
	op.sent = 0
	op.total = 0
	op.err = nil

	if err != nil {
		return sent, err
	}
	return sent, serr
}
