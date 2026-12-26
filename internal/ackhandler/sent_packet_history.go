package ackhandler

import (
	"fmt"

	"github.com/daeuniverse/quic-go/internal/protocol"
)

type sentPacketHistory struct {
	// ring is a power-of-2 circular buffer indexed by (head + i) & (len(ring) - 1).
	// Logical index 0 is always non-nil whenever length > 0, and logical index i
	// corresponds to packet number ring[head].PacketNumber + i.
	ring   []*packet
	head   int
	length int

	numOutstanding int

	highestPacketNumber protocol.PacketNumber
}

func newSentPacketHistory(isAppData bool) *sentPacketHistory {
	cap := 8
	if isAppData {
		cap = 32
	}
	return &sentPacketHistory{
		ring:                make([]*packet, cap),
		highestPacketNumber: protocol.InvalidPacketNumber,
	}
}

func (h *sentPacketHistory) checkSequentialPacketNumberUse(pn protocol.PacketNumber) {
	if h.highestPacketNumber != protocol.InvalidPacketNumber {
		if pn != h.highestPacketNumber+1 {
			panic("non-sequential packet number use")
		}
	}
}

func (h *sentPacketHistory) push(p *packet) {
	if h.length == len(h.ring) {
		newRing := make([]*packet, len(h.ring)*2)
		firstPart := len(h.ring) - h.head
		copy(newRing, h.ring[h.head:])
		copy(newRing[firstPart:], h.ring[:h.head])
		h.ring = newRing
		h.head = 0
	}
	h.ring[(h.head+h.length)&(len(h.ring)-1)] = p
	h.length++
}

func (h *sentPacketHistory) at(i int) *packet {
	return h.ring[(h.head+i)&(len(h.ring)-1)]
}

func (h *sentPacketHistory) setAt(i int, p *packet) {
	h.ring[(h.head+i)&(len(h.ring)-1)] = p
}

func (h *sentPacketHistory) SkippedPacket(pn protocol.PacketNumber) {
	h.checkSequentialPacketNumberUse(pn)
	h.highestPacketNumber = pn
	p := getPacket()
	p.PacketNumber = pn
	p.skippedPacket = true
	h.push(p)
}

func (h *sentPacketHistory) SentNonAckElicitingPacket(pn protocol.PacketNumber) {
	h.checkSequentialPacketNumberUse(pn)
	h.highestPacketNumber = pn
	if h.length > 0 {
		h.push(nil)
	}
}

func (h *sentPacketHistory) SentAckElicitingPacket(p *packet) {
	h.checkSequentialPacketNumberUse(p.PacketNumber)
	h.highestPacketNumber = p.PacketNumber
	h.push(p)
	if p.outstanding() {
		h.numOutstanding++
	}
}

// Iterate iterates through all packets.
func (h *sentPacketHistory) Iterate(cb func(*packet) (cont bool, err error)) error {
	for i := 0; i < h.length; {
		p := h.ring[(h.head+i)&(len(h.ring)-1)]
		if p == nil {
			i++
			continue
		}
		pPN := p.PacketNumber
		cont, err := cb(p)
		if err != nil {
			return err
		}
		if !cont {
			return nil
		}
		// The callback may have removed p (or earlier packets) and advanced h.head
		// via cleanupStart. Recompute the next logical index from the current head's
		// packet number so we never skip or revisit any packet.
		if h.length == 0 {
			return nil
		}
		firstPN := h.ring[h.head].PacketNumber
		nextPN := pPN + 1
		if nextPN <= firstPN {
			i = 0
		} else {
			i = int(nextPN - firstPN)
		}
	}
	return nil
}

// FirstOutstanding returns the first outstanding packet.
func (h *sentPacketHistory) FirstOutstanding() *packet {
	if !h.HasOutstandingPackets() {
		return nil
	}
	mask := len(h.ring) - 1
	for i := 0; i < h.length; i++ {
		if p := h.ring[(h.head+i)&mask]; p != nil && p.outstanding() {
			return p
		}
	}
	return nil
}

// FirstRetransmittableOutstanding returns the first outstanding packet that
// carries retransmittable frames, skipping pure DATAGRAM packets (RFC 9221)
// so PTO probes do not discard tracked in-flight datagrams.
func (h *sentPacketHistory) FirstRetransmittableOutstanding() *packet {
	if !h.HasOutstandingPackets() {
		return nil
	}
	mask := len(h.ring) - 1
	for i := 0; i < h.length; i++ {
		if p := h.ring[(h.head+i)&mask]; p != nil && p.outstanding() && !p.noRetransmittableFrames {
			return p
		}
	}
	return nil
}

func (h *sentPacketHistory) Len() int {
	return h.length
}

func (h *sentPacketHistory) Remove(pn protocol.PacketNumber) error {
	if h.length == 0 {
		return fmt.Errorf("packet %d not found in sent packet history", pn)
	}
	touchedHead, err := h.removeBatchPacket(h.ring[h.head].PacketNumber, pn)
	if err != nil {
		return err
	}
	if touchedHead {
		h.cleanupStart()
	}
	if h.length > 0 && h.ring[h.head] == nil {
		panic("remove failed")
	}
	return nil
}

// removeBatchPacket removes pn relative to firstPN (the head packet number captured
// before a batch removal) without advancing h.head; the caller must invoke
// cleanupStart once after the batch if any call returned touchedHead == true.
func (h *sentPacketHistory) removeBatchPacket(firstPN, pn protocol.PacketNumber) (touchedHead bool, err error) {
	if h.length == 0 || pn < firstPN {
		return false, fmt.Errorf("packet %d not found in sent packet history", pn)
	}
	idx := int(pn - firstPN)
	if idx >= h.length {
		return false, fmt.Errorf("packet %d not found in sent packet history", pn)
	}
	p := h.at(idx)
	if p == nil {
		return false, fmt.Errorf("packet %d not found in sent packet history", pn)
	}
	if p.outstanding() {
		h.numOutstanding--
		if h.numOutstanding < 0 {
			panic("negative number of outstanding packets")
		}
	}
	h.setAt(idx, nil)
	for idx > 0 {
		idx--
		sp := h.at(idx)
		if sp == nil || !sp.skippedPacket {
			break
		}
		h.setAt(idx, nil)
		putPacket(sp)
	}
	return idx == 0, nil
}

// getIndex gets the logical index of packet p in the ring.
func (h *sentPacketHistory) getIndex(p protocol.PacketNumber) (int, bool) {
	if h.length == 0 {
		return 0, false
	}
	first := h.ring[h.head].PacketNumber
	if p < first {
		return 0, false
	}
	index := int(p - first)
	if index > h.length-1 {
		return 0, false
	}
	return index, true
}

func (h *sentPacketHistory) HasOutstandingPackets() bool {
	return h.numOutstanding > 0
}

// delete all nil entries at the beginning of the ring in O(1) per nil entry.
func (h *sentPacketHistory) cleanupStart() {
	mask := len(h.ring) - 1
	for h.length > 0 && h.ring[h.head] == nil {
		h.head = (h.head + 1) & mask
		h.length--
	}
	if h.length == 0 {
		h.head = 0
	}
}

func (h *sentPacketHistory) LowestPacketNumber() protocol.PacketNumber {
	if h.length == 0 {
		return protocol.InvalidPacketNumber
	}
	return h.ring[h.head].PacketNumber
}

func (h *sentPacketHistory) DeclareLost(pn protocol.PacketNumber) {
	idx, ok := h.getIndex(pn)
	if !ok {
		return
	}
	p := h.at(idx)
	if p.outstanding() {
		h.numOutstanding--
		if h.numOutstanding < 0 {
			panic("negative number of outstanding packets")
		}
	}
	h.setAt(idx, nil)
	if idx == 0 {
		h.cleanupStart()
	}
}

// drain removes all packets from the ring, invoking fn on each non-nil packet
// after clearing its slot. The backing ring and highestPacketNumber are
// preserved so any subsequent history operations remain valid.
func (h *sentPacketHistory) drain(fn func(*packet)) {
	mask := len(h.ring) - 1
	for i := 0; i < h.length; i++ {
		idx := (h.head + i) & mask
		if p := h.ring[idx]; p != nil {
			h.ring[idx] = nil
			fn(p)
		}
	}
	h.head = 0
	h.length = 0
	h.numOutstanding = 0
}
