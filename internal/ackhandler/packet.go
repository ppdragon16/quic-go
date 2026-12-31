package ackhandler

import (
	"time"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
)

// A Packet is a packet
type packet struct {
	SendTime        time.Time
	PacketNumber    protocol.PacketNumber
	ccPacketNumber  protocol.PacketNumber // monotonic packet number across all spaces for external congestion controllers
	StreamFrames    []StreamFrame
	Frames          []Frame
	LargestAcked    protocol.PacketNumber // InvalidPacketNumber if the packet doesn't contain an ACK
	Length          protocol.ByteCount
	EncryptionLevel protocol.EncryptionLevel
	ecn             protocol.ECN

	IsPathMTUProbePacket bool // We don't report the loss of Path MTU probe packets to the congestion controller.

	includedInBytesInFlight bool
	declaredLost            bool
	skippedPacket           bool
	// noRetransmittableFrames marks packets that were sent without any
	// retained frame -- a DATAGRAM-only packet is ack-eliciting but its
	// frame is pooled right after serialization and is never retransmitted
	// (RFC 9221). Losing such a packet has nothing to requeue.
	noRetransmittableFrames bool
}

func (p *packet) outstanding() bool {
	return !p.declaredLost && !p.skippedPacket && !p.IsPathMTUProbePacket
}

var packetPool = utils.NewPool(func() *packet { return &packet{} }, packetPoolMax)

// packetPoolMax bounds how many packets the pool retains (~120B each).
const packetPoolMax = 4096

func getPacket() *packet {
	p := packetPool.Get()
	*p = packet{}
	return p
}

func putPacket(p *packet) {
	PutFrames(p.Frames)
	PutStreamFrames(p.StreamFrames)
	p.Frames = nil
	p.StreamFrames = nil
	packetPool.Put(p)
}

func putPackets(ps []*packet) {
	if len(ps) == 0 {
		return
	}
	var framesBuf [32][]Frame
	var streamFramesBuf [32][]StreamFrame
	nFrames := 0
	nStreamFrames := 0
	for _, p := range ps {
		if f := p.Frames; f != nil {
			if cap(f) >= frameSlicePoolMinCap && cap(f) <= frameSlicePoolMaxCap {
				clear(f)
				framesBuf[nFrames] = f[:0]
				nFrames++
				if nFrames == len(framesBuf) {
					framesPool.PutBatch(framesBuf[:nFrames])
					nFrames = 0
				}
			}
			p.Frames = nil
		}
		if sf := p.StreamFrames; sf != nil {
			if cap(sf) >= frameSlicePoolMinCap && cap(sf) <= frameSlicePoolMaxCap {
				clear(sf)
				streamFramesBuf[nStreamFrames] = sf[:0]
				nStreamFrames++
				if nStreamFrames == len(streamFramesBuf) {
					streamFramesPool.PutBatch(streamFramesBuf[:nStreamFrames])
					nStreamFrames = 0
				}
			}
			p.StreamFrames = nil
		}
	}
	if nFrames > 0 {
		framesPool.PutBatch(framesBuf[:nFrames])
	}
	if nStreamFrames > 0 {
		streamFramesPool.PutBatch(streamFramesBuf[:nStreamFrames])
	}
	packetPool.PutBatch(ps)
}
