package quic

import (
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"golang.org/x/exp/rand"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	"github.com/daeuniverse/quic-go/internal/handshake"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/qerr"
	"github.com/daeuniverse/quic-go/internal/wire"
	"github.com/daeuniverse/quic-go/quicvarint"
)

var errNothingToPack = errors.New("nothing to pack")

// sharedPingFrame is the single, shared PING frame instance. wire.PingFrame is
// a zero-field struct that is only ever type-switched, never mutated, so one
// instance serves every ping and saves a heap allocation per ACK-eliciting
// ping packet.
var sharedPingFrame = &wire.PingFrame{}

type packer interface {
	PackCoalescedPacket(onlyAck bool, maxPacketSize protocol.ByteCount, now time.Time, v protocol.Version) (*coalescedPacket, error)
	PackAckOnlyPacket(maxPacketSize protocol.ByteCount, now time.Time, v protocol.Version) (shortHeaderPacket, *packetBuffer, error)
	AppendPacket(buf *packetBuffer, maxPacketSize protocol.ByteCount, now time.Time, v protocol.Version) (shortHeaderPacket, error)
	MaybePackProbePacket(protocol.EncryptionLevel, protocol.ByteCount, time.Time, protocol.Version) (*coalescedPacket, error)
	PackConnectionClose(*qerr.TransportError, protocol.ByteCount, protocol.Version) (*coalescedPacket, error)
	PackApplicationClose(*qerr.ApplicationError, protocol.ByteCount, protocol.Version) (*coalescedPacket, error)
	PackMTUProbePacket(ping ackhandler.Frame, size protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *packetBuffer, error)

	SetToken([]byte)
}

type sealer interface {
	handshake.LongHeaderSealer
}

type payload struct {
	streamFrames []ackhandler.StreamFrame
	frames       []ackhandler.Frame
	// datagram rides outside frames: it is pooled right after serialization
	// and must not be retained by the sent-packet history (RFC 9221: never
	// retransmitted). See appendPacketPayload.
	datagram *wire.DatagramFrame
	ack      *wire.AckFrame
	length   protocol.ByteCount
	// set by appendPacketPayload before the datagram is pooled
	ackEliciting bool
}

type longHeaderPacket struct {
	header       *wire.ExtendedHeader
	ack          *wire.AckFrame
	frames       []ackhandler.Frame
	streamFrames []ackhandler.StreamFrame // only used for 0-RTT packets
	// precomputed at pack time: a pooled DATAGRAM frame in a 0-RTT packet
	// does not survive in frames when frameContentTracing is disabled.
	ackEliciting bool

	length protocol.ByteCount
}

type shortHeaderPacket struct {
	PacketNumber         protocol.PacketNumber
	Frames               []ackhandler.Frame
	StreamFrames         []ackhandler.StreamFrame
	Ack                  *wire.AckFrame
	Length               protocol.ByteCount
	IsPathMTUProbePacket bool
	// precomputed at pack time: a pooled DATAGRAM frame does not survive in
	// Frames, so deriving this from Frames later would miss it.
	AckEliciting bool

	// used for logging
	DestConnID      protocol.ConnectionID
	PacketNumberLen protocol.PacketNumberLen
	KeyPhase        protocol.KeyPhaseBit
}

func (p *shortHeaderPacket) IsAckEliciting() bool {
	return p.AckEliciting || len(p.StreamFrames) > 0 || ackhandler.HasAckElicitingFrames(p.Frames)
}

type coalescedPacket struct {
	buffer         *packetBuffer
	longHdrPackets []*longHeaderPacket
	shortHdrPacket *shortHeaderPacket
}

// IsOnlyShortHeaderPacket says if this packet only contains a short header packet (and no long header packets).
func (p *coalescedPacket) IsOnlyShortHeaderPacket() bool {
	return len(p.longHdrPackets) == 0 && p.shortHdrPacket != nil
}

func (p *longHeaderPacket) EncryptionLevel() protocol.EncryptionLevel {
	//nolint:exhaustive // Will never be called for Retry packets (and they don't have encrypted data).
	switch p.header.Type {
	case protocol.PacketTypeInitial:
		return protocol.EncryptionInitial
	case protocol.PacketTypeHandshake:
		return protocol.EncryptionHandshake
	case protocol.PacketType0RTT:
		return protocol.Encryption0RTT
	default:
		panic("can't determine encryption level")
	}
}

func (p *longHeaderPacket) IsAckEliciting() bool {
	return p.ackEliciting || len(p.streamFrames) > 0 || ackhandler.HasAckElicitingFrames(p.frames)
}

type packetNumberManager interface {
	PeekPacketNumber(protocol.EncryptionLevel) (protocol.PacketNumber, protocol.PacketNumberLen)
	PopPacketNumber(protocol.EncryptionLevel) protocol.PacketNumber
}

type sealingManager interface {
	GetInitialSealer() (handshake.LongHeaderSealer, error)
	GetHandshakeSealer() (handshake.LongHeaderSealer, error)
	Get0RTTSealer() (handshake.LongHeaderSealer, error)
	Get1RTTSealer() (handshake.ShortHeaderSealer, error)
}

type frameSource interface {
	HasData() bool
	Append([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount, time.Time, protocol.Version) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount)
}

type ackFrameSource interface {
	GetAckFrame(_ protocol.EncryptionLevel, now time.Time, onlyIfQueued bool) *wire.AckFrame
}

type packetPacker struct {
	srcConnID     protocol.ConnectionID
	getDestConnID func() protocol.ConnectionID

	perspective protocol.Perspective
	cryptoSetup sealingManager

	initialStream   *initialCryptoStream
	handshakeStream *cryptoStream

	token []byte

	pnManager           packetNumberManager
	framer              frameSource
	acks                ackFrameSource
	datagramQueue       *datagramQueue
	retransmissionQueue *retransmissionQueue
	// frameContentTracing mirrors whether anything reads frame contents
	// after packing (qlog tracer or debug logging). When set, pooled
	// send-side DATAGRAM frames are snapshotted before they return to the
	// pool; when clear (normal operation) nothing reads them.
	frameContentTracing bool
	rand                rand.Rand

	numNonAckElicitingAcks int
}

var _ packer = &packetPacker{}

func newPacketPacker(
	srcConnID protocol.ConnectionID,
	getDestConnID func() protocol.ConnectionID,
	initialStream *initialCryptoStream,
	handshakeStream *cryptoStream,
	packetNumberManager packetNumberManager,
	retransmissionQueue *retransmissionQueue,
	cryptoSetup sealingManager,
	framer frameSource,
	acks ackFrameSource,
	datagramQueue *datagramQueue,
	perspective protocol.Perspective,
	frameContentTracing bool,
) *packetPacker {
	var b [8]byte
	_, _ = crand.Read(b[:])

	return &packetPacker{
		cryptoSetup:         cryptoSetup,
		getDestConnID:       getDestConnID,
		srcConnID:           srcConnID,
		initialStream:       initialStream,
		handshakeStream:     handshakeStream,
		retransmissionQueue: retransmissionQueue,
		datagramQueue:       datagramQueue,
		perspective:         perspective,
		framer:              framer,
		acks:                acks,
		rand:                *rand.New(rand.NewSource(binary.BigEndian.Uint64(b[:]))),
		pnManager:           packetNumberManager,
		frameContentTracing: frameContentTracing,
	}
}

// PackConnectionClose packs a packet that closes the connection with a transport error.
func (p *packetPacker) PackConnectionClose(e *qerr.TransportError, maxPacketSize protocol.ByteCount, v protocol.Version) (*coalescedPacket, error) {
	var reason string
	// don't send details of crypto errors
	if !e.ErrorCode.IsCryptoError() {
		reason = e.ErrorMessage
	}
	return p.packConnectionClose(false, uint64(e.ErrorCode), e.FrameType, reason, maxPacketSize, v)
}

// PackApplicationClose packs a packet that closes the connection with an application error.
func (p *packetPacker) PackApplicationClose(e *qerr.ApplicationError, maxPacketSize protocol.ByteCount, v protocol.Version) (*coalescedPacket, error) {
	return p.packConnectionClose(true, uint64(e.ErrorCode), 0, e.ErrorMessage, maxPacketSize, v)
}

func (p *packetPacker) packConnectionClose(
	isApplicationError bool,
	errorCode uint64,
	frameType uint64,
	reason string,
	maxPacketSize protocol.ByteCount,
	v protocol.Version,
) (*coalescedPacket, error) {
	var sealers [4]sealer
	var hdrs [3]*wire.ExtendedHeader
	var payloads [4]payload
	var ccfs [4]*wire.ConnectionCloseFrame
	var size protocol.ByteCount
	var connID protocol.ConnectionID
	var oneRTTPacketNumber protocol.PacketNumber
	var oneRTTPacketNumberLen protocol.PacketNumberLen
	var keyPhase protocol.KeyPhaseBit // only set for 1-RTT
	var numLongHdrPackets uint8
	encLevels := [4]protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption0RTT, protocol.Encryption1RTT}
	for i, encLevel := range encLevels {
		if p.perspective == protocol.PerspectiveServer && encLevel == protocol.Encryption0RTT {
			continue
		}
		ccf := &wire.ConnectionCloseFrame{
			IsApplicationError: isApplicationError,
			ErrorCode:          errorCode,
			FrameType:          frameType,
			ReasonPhrase:       reason,
		}
		// don't send application errors in Initial or Handshake packets
		if isApplicationError && (encLevel == protocol.EncryptionInitial || encLevel == protocol.EncryptionHandshake) {
			ccf.IsApplicationError = false
			ccf.ErrorCode = uint64(qerr.ApplicationErrorErrorCode)
			ccf.ReasonPhrase = ""
		}
		pl := payload{
			frames: []ackhandler.Frame{{Frame: ccf}},
			length: ccf.Length(v),
		}

		var sealer sealer
		var err error
		switch encLevel {
		case protocol.EncryptionInitial:
			sealer, err = p.cryptoSetup.GetInitialSealer()
		case protocol.EncryptionHandshake:
			sealer, err = p.cryptoSetup.GetHandshakeSealer()
		case protocol.Encryption0RTT:
			sealer, err = p.cryptoSetup.Get0RTTSealer()
		case protocol.Encryption1RTT:
			var s handshake.ShortHeaderSealer
			s, err = p.cryptoSetup.Get1RTTSealer()
			if err == nil {
				keyPhase = s.KeyPhase()
			}
			sealer = s
		}
		if err == handshake.ErrKeysNotYetAvailable || err == handshake.ErrKeysDropped {
			continue
		}
		if err != nil {
			return nil, err
		}
		sealers[i] = sealer
		ccfs[i] = ccf
		var hdr *wire.ExtendedHeader
		if encLevel == protocol.Encryption1RTT {
			connID = p.getDestConnID()
			oneRTTPacketNumber, oneRTTPacketNumberLen = p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
			size += p.shortHeaderPacketLength(connID, oneRTTPacketNumberLen, pl) + protocol.ByteCount(sealer.Overhead())
		} else {
			hdr = p.getLongHeader(encLevel, v)
			hdrs[i] = hdr
			size += p.longHeaderPacketLength(hdr, pl, v) + protocol.ByteCount(sealer.Overhead())
			numLongHdrPackets++
		}
		payloads[i] = pl
	}
	buffer := getPacketBuffer()
	limit := min(maxPacketSize, protocol.ByteCount(buffer.Cap()))
	recomputeSize := func() protocol.ByteCount {
		var total protocol.ByteCount
		for i, encLevel := range encLevels {
			if sealers[i] == nil {
				continue
			}
			if encLevel == protocol.Encryption1RTT {
				total += p.shortHeaderPacketLength(connID, oneRTTPacketNumberLen, payloads[i]) + protocol.ByteCount(sealers[i].Overhead())
			} else {
				total += p.longHeaderPacketLength(hdrs[i], payloads[i], v) + protocol.ByteCount(sealers[i].Overhead())
			}
		}
		return total
	}
	// Truncate the reason phrase (RFC 9000 §10.2.3) if the coalesced close
	// packets exceed the packet buffer or maxPacketSize.
	for size > limit && len(reason) > 0 {
		var reasonCopies protocol.ByteCount
		for i := range encLevels {
			if sealers[i] != nil && len(ccfs[i].ReasonPhrase) > 0 {
				reasonCopies++
			}
		}
		if reasonCopies == 0 {
			break
		}
		excess := size - limit
		trim := (excess + reasonCopies - 1) / reasonCopies
		if int(trim) >= len(reason) {
			reason = ""
		} else {
			cut := len(reason) - int(trim)
			for cut > 0 && !utf8.RuneStart(reason[cut]) {
				cut--
			}
			reason = reason[:cut]
		}
		for i := range encLevels {
			if sealers[i] != nil && len(ccfs[i].ReasonPhrase) > 0 {
				ccfs[i].ReasonPhrase = reason
				payloads[i].length = ccfs[i].Length(v)
			}
		}
		size = recomputeSize()
	}
	// If the coalesced close packets still exceed limit (e.g. an oversized
	// Initial token), strip the Initial token first, then drop lower-priority
	// encryption levels so packing never overflows the packet buffer.
	if size > limit && sealers[0] != nil && len(hdrs[0].Token) > 0 {
		hdrs[0].Token = nil
		size = recomputeSize()
	}
	if size > limit {
		// Drop lower-priority encryption levels (Initial, 0-RTT, Handshake) in
		// order, preserving the highest available encryption level.
		for _, dropIdx := range [3]int{0, 2, 1} {
			if size <= limit {
				break
			}
			if sealers[dropIdx] == nil {
				continue
			}
			sealers[dropIdx] = nil
			numLongHdrPackets--
			size = recomputeSize()
		}
	}
	if size == 0 || size > limit {
		buffer.Release()
		return nil, fmt.Errorf("PacketPacker BUG: connection close packet too large (%d bytes, limit %d bytes)", size, limit)
	}
	packet := &coalescedPacket{
		buffer:         buffer,
		longHdrPackets: make([]*longHeaderPacket, 0, numLongHdrPackets),
	}
	for i, encLevel := range encLevels {
		if sealers[i] == nil {
			continue
		}
		var paddingLen protocol.ByteCount
		if encLevel == protocol.EncryptionInitial {
			paddingLen = p.initialPaddingLen(payloads[i].frames, size, limit)
		}
		if encLevel == protocol.Encryption1RTT {
			shp, err := p.appendShortHeaderPacket(buffer, connID, oneRTTPacketNumber, oneRTTPacketNumberLen, keyPhase, payloads[i], paddingLen, limit, sealers[i], false, v)
			if err != nil {
				buffer.Release()
				return nil, err
			}
			packet.shortHdrPacket = &shp
		} else {
			longHdrPacket, err := p.appendLongHeaderPacket(buffer, hdrs[i], payloads[i], paddingLen, encLevel, sealers[i], v)
			if err != nil {
				buffer.Release()
				return nil, err
			}
			packet.longHdrPackets = append(packet.longHdrPackets, longHdrPacket)
		}
	}
	return packet, nil
}

// longHeaderPacketLength calculates the length of a serialized long header packet.
// It takes into account that packets that have a tiny payload need to be padded,
// such that len(payload) + packet number len >= 4 + AEAD overhead
func (p *packetPacker) longHeaderPacketLength(hdr *wire.ExtendedHeader, pl payload, v protocol.Version) protocol.ByteCount {
	var paddingLen protocol.ByteCount
	pnLen := protocol.ByteCount(hdr.PacketNumberLen)
	if pl.length < 4-pnLen {
		paddingLen = 4 - pnLen - pl.length
	}
	return hdr.GetLength(v) + pl.length + paddingLen
}

// shortHeaderPacketLength calculates the length of a serialized short header packet.
// It takes into account that packets that have a tiny payload need to be padded,
// such that len(payload) + packet number len >= 4 + AEAD overhead
func (p *packetPacker) shortHeaderPacketLength(connID protocol.ConnectionID, pnLen protocol.PacketNumberLen, pl payload) protocol.ByteCount {
	var paddingLen protocol.ByteCount
	if pl.length < 4-protocol.ByteCount(pnLen) {
		paddingLen = 4 - protocol.ByteCount(pnLen) - pl.length
	}
	return wire.ShortHeaderLen(connID, pnLen) + pl.length + paddingLen
}

// size is the expected size of the packet, if no padding was applied.
func (p *packetPacker) initialPaddingLen(frames []ackhandler.Frame, currentSize, maxPacketSize protocol.ByteCount) protocol.ByteCount {
	// For the server, only ack-eliciting Initial packets need to be padded.
	if p.perspective == protocol.PerspectiveServer && !ackhandler.HasAckElicitingFrames(frames) {
		return 0
	}
	if currentSize >= maxPacketSize {
		return 0
	}
	return maxPacketSize - currentSize
}

// PackCoalescedPacket packs a new packet.
// It packs an Initial / Handshake if there is data to send in these packet number spaces.
// It should only be called before the handshake is confirmed.
func (p *packetPacker) PackCoalescedPacket(onlyAck bool, maxSize protocol.ByteCount, now time.Time, v protocol.Version) (*coalescedPacket, error) {
	var (
		initialHdr, handshakeHdr, zeroRTTHdr                            *wire.ExtendedHeader
		initialPayload, handshakePayload, zeroRTTPayload, oneRTTPayload payload
		oneRTTPacketNumber                                              protocol.PacketNumber
		oneRTTPacketNumberLen                                           protocol.PacketNumberLen
	)
	// Try packing an Initial packet.
	initialSealer, err := p.cryptoSetup.GetInitialSealer()
	if err != nil && err != handshake.ErrKeysDropped {
		return nil, err
	}
	var size protocol.ByteCount
	if initialSealer != nil {
		initialHdr, initialPayload = p.maybeGetCryptoPacket(
			maxSize-protocol.ByteCount(initialSealer.Overhead()),
			protocol.EncryptionInitial,
			now,
			onlyAck,
			true,
			v,
		)
		if initialPayload.length > 0 {
			size += p.longHeaderPacketLength(initialHdr, initialPayload, v) + protocol.ByteCount(initialSealer.Overhead())
		}
	}

	// Add a Handshake packet.
	var handshakeSealer sealer
	if (onlyAck && size == 0) || (!onlyAck && size < maxSize-protocol.MinCoalescedPacketSize) {
		var err error
		handshakeSealer, err = p.cryptoSetup.GetHandshakeSealer()
		if err != nil && err != handshake.ErrKeysDropped && err != handshake.ErrKeysNotYetAvailable {
			return nil, err
		}
		if handshakeSealer != nil {
			handshakeHdr, handshakePayload = p.maybeGetCryptoPacket(
				maxSize-size-protocol.ByteCount(handshakeSealer.Overhead()),
				protocol.EncryptionHandshake,
				now,
				onlyAck,
				size == 0,
				v,
			)
			if handshakePayload.length > 0 {
				s := p.longHeaderPacketLength(handshakeHdr, handshakePayload, v) + protocol.ByteCount(handshakeSealer.Overhead())
				size += s
			}
		}
	}

	// Add a 0-RTT / 1-RTT packet.
	var zeroRTTSealer sealer
	var oneRTTSealer handshake.ShortHeaderSealer
	var connID protocol.ConnectionID
	var kp protocol.KeyPhaseBit
	if (onlyAck && size == 0) || (!onlyAck && size < maxSize-protocol.MinCoalescedPacketSize) {
		var err error
		oneRTTSealer, err = p.cryptoSetup.Get1RTTSealer()
		if err != nil && err != handshake.ErrKeysDropped && err != handshake.ErrKeysNotYetAvailable {
			return nil, err
		}
		if err == nil { // 1-RTT
			kp = oneRTTSealer.KeyPhase()
			connID = p.getDestConnID()
			oneRTTPacketNumber, oneRTTPacketNumberLen = p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
			hdrLen := wire.ShortHeaderLen(connID, oneRTTPacketNumberLen)
			oneRTTPayload = p.maybeGetShortHeaderPacket(oneRTTSealer, hdrLen, maxSize-size, onlyAck, size == 0, size > 0, now, v)
			if oneRTTPayload.length > 0 {
				size += p.shortHeaderPacketLength(connID, oneRTTPacketNumberLen, oneRTTPayload) + protocol.ByteCount(oneRTTSealer.Overhead())
			}
		} else if p.perspective == protocol.PerspectiveClient && !onlyAck { // 0-RTT packets can't contain ACK frames
			var err error
			zeroRTTSealer, err = p.cryptoSetup.Get0RTTSealer()
			if err != nil && err != handshake.ErrKeysDropped && err != handshake.ErrKeysNotYetAvailable {
				return nil, err
			}
			if zeroRTTSealer != nil {
				zeroRTTHdr, zeroRTTPayload = p.maybeGetAppDataPacketFor0RTT(zeroRTTSealer, maxSize-size, size > 0, now, v)
				if zeroRTTPayload.length > 0 {
					size += p.longHeaderPacketLength(zeroRTTHdr, zeroRTTPayload, v) + protocol.ByteCount(zeroRTTSealer.Overhead())
				}
			}
		}
	}

	if initialPayload.length == 0 && handshakePayload.length == 0 && zeroRTTPayload.length == 0 && oneRTTPayload.length == 0 {
		return nil, nil
	}

	buffer := getPacketBuffer()
	packet := &coalescedPacket{
		buffer:         buffer,
		longHdrPackets: make([]*longHeaderPacket, 0, 3),
	}
	if initialPayload.length > 0 {
		padding := p.initialPaddingLen(initialPayload.frames, size, maxSize)
		cont, err := p.appendLongHeaderPacket(buffer, initialHdr, initialPayload, padding, protocol.EncryptionInitial, initialSealer, v)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		packet.longHdrPackets = append(packet.longHdrPackets, cont)
	}
	if handshakePayload.length > 0 {
		cont, err := p.appendLongHeaderPacket(buffer, handshakeHdr, handshakePayload, 0, protocol.EncryptionHandshake, handshakeSealer, v)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		packet.longHdrPackets = append(packet.longHdrPackets, cont)
	}
	if zeroRTTPayload.length > 0 {
		longHdrPacket, err := p.appendLongHeaderPacket(buffer, zeroRTTHdr, zeroRTTPayload, 0, protocol.Encryption0RTT, zeroRTTSealer, v)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		packet.longHdrPackets = append(packet.longHdrPackets, longHdrPacket)
	} else if oneRTTPayload.length > 0 {
		shp, err := p.appendShortHeaderPacket(buffer, connID, oneRTTPacketNumber, oneRTTPacketNumberLen, kp, oneRTTPayload, 0, maxSize, oneRTTSealer, false, v)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		packet.shortHdrPacket = &shp
	}
	return packet, nil
}

// PackAckOnlyPacket packs a packet containing only an ACK in the application data packet number space.
// It should be called after the handshake is confirmed.
func (p *packetPacker) PackAckOnlyPacket(maxSize protocol.ByteCount, now time.Time, v protocol.Version) (shortHeaderPacket, *packetBuffer, error) {
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, nil, err
	}
	pn, pnLen := p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
	connID := p.getDestConnID()
	hdrLen := wire.ShortHeaderLen(connID, pnLen)
	pl := p.maybeGetShortHeaderPacket(sealer, hdrLen, maxSize, true, true, false, now, v)
	if pl.length == 0 {
		return shortHeaderPacket{}, nil, errNothingToPack
	}
	buf := getPacketBuffer()
	packet, err := p.appendShortHeaderPacket(buf, connID, pn, pnLen, sealer.KeyPhase(), pl, 0, maxSize, sealer, false, v)
	if err != nil {
		buf.Release()
		return shortHeaderPacket{}, nil, err
	}
	return packet, buf, nil
}

// AppendPacket packs a packet in the application data packet number space.
// It should be called after the handshake is confirmed.
func (p *packetPacker) AppendPacket(buf *packetBuffer, maxSize protocol.ByteCount, now time.Time, v protocol.Version) (shortHeaderPacket, error) {
	return p.appendPacket(buf, false, maxSize, now, v)
}

// appendPacketLazy composes the next 1-RTT packet and acquires a packetBuffer
// (large or normal) only if buf is nil and there is actually a payload to pack.
// It also reports whether more 1-RTT data is queued (moreToSend), allowing
// sendPacketsWithGSO / sendPacketsWithoutGSO to flush immediately without a
// redundant second pack pass and avoid checking out a 20 KiB GSO buffer for
// single-packet / ACK-only sends.
func (p *packetPacker) appendPacketLazy(
	buf *packetBuffer,
	large bool,
	maxPacketSize protocol.ByteCount,
	cappedByGSO bool,
	now time.Time,
	v protocol.Version,
) (shortHeaderPacket, *packetBuffer, bool /* moreToSend */, error) {
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, buf, false, err
	}
	pn, pnLen := p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
	connID := p.getDestConnID()
	hdrLen := wire.ShortHeaderLen(connID, pnLen)
	maxPayloadSize := maxPacketSize - hdrLen - protocol.ByteCount(sealer.Overhead())
	var pl payload
	if maxPayloadSize > 0 && maxPayloadSize >= 4-protocol.ByteCount(pnLen) {
		pl = p.maybeGetShortHeaderPacket(sealer, hdrLen, maxPacketSize, false, !cappedByGSO, cappedByGSO, now, v)
	}
	if pl.length == 0 {
		if cappedByGSO {
			hasMore := p.framer.HasData() || p.retransmissionQueue.HasAppData() || (p.datagramQueue != nil && p.datagramQueue.HasData())
			return shortHeaderPacket{}, buf, hasMore, errNothingToPack
		}
		return shortHeaderPacket{}, buf, false, errNothingToPack
	}
	hasMoreDatagrams := p.datagramQueue != nil && p.datagramQueue.HasData()
	hasMore := p.framer.HasData() || p.retransmissionQueue.HasAppData() || hasMoreDatagrams
	if buf == nil {
		if large && hasMore {
			var paddingLen protocol.ByteCount
			if pl.length < 4-protocol.ByteCount(pnLen) {
				paddingLen = 4 - protocol.ByteCount(pnLen) - pl.length
			}
			pktSize := hdrLen + pl.length + paddingLen + protocol.ByteCount(sealer.Overhead())
			useLarge := pktSize == maxPacketSize
			if !useLarge && pl.datagram != nil && hasMoreDatagrams {
				nextLen := p.datagramQueue.PeekNextLen(v)
				maxNextPayload := pktSize - hdrLen - protocol.ByteCount(sealer.Overhead())
				useLarge = nextLen > 0 && nextLen <= maxNextPayload
			}
			if useLarge {
				buf = getLargePacketBuffer()
			} else {
				buf = getPacketBuffer()
			}
		} else {
			buf = getPacketBuffer()
		}
	}
	kp := sealer.KeyPhase()
	pkt, err := p.appendShortHeaderPacket(buf, connID, pn, pnLen, kp, pl, 0, maxPacketSize, sealer, false, v)
	return pkt, buf, hasMore, err
}

func (p *packetPacker) appendPacket(
	buf *packetBuffer,
	onlyAck bool,
	maxPacketSize protocol.ByteCount,
	now time.Time,
	v protocol.Version,
) (shortHeaderPacket, error) {
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, err
	}
	pn, pnLen := p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
	connID := p.getDestConnID()
	hdrLen := wire.ShortHeaderLen(connID, pnLen)
	pl := p.maybeGetShortHeaderPacket(sealer, hdrLen, maxPacketSize, onlyAck, true, false, now, v)
	if pl.length == 0 {
		return shortHeaderPacket{}, errNothingToPack
	}
	kp := sealer.KeyPhase()

	return p.appendShortHeaderPacket(buf, connID, pn, pnLen, kp, pl, 0, maxPacketSize, sealer, false, v)
}

// minLongHeaderPacketLength returns a lower bound on the unencrypted length
// (header + minimum payload/padding, excluding AEAD overhead) of a long-header
// packet at encLevel, without peeking packet numbers or consuming queued ACKs.
func (p *packetPacker) minLongHeaderPacketLength(encLevel protocol.EncryptionLevel) protocol.ByteCount {
	// 1B type + 4B version + 1B dstCIDLen + dstCID + 1B srcCIDLen + srcCID + 2B length
	// plus at least 4 bytes for (packet number + payload/padding).
	l := protocol.ByteCount(1 + 4 + 1 + p.getDestConnID().Len() + 1 + p.srcConnID.Len() + 2 + 4)
	if encLevel == protocol.EncryptionInitial {
		l += protocol.ByteCount(quicvarint.Len(uint64(len(p.token))) + len(p.token))
	}
	return l
}

type ackRequeuer interface {
	RequeueAck(protocol.EncryptionLevel)
}

func requeueAck(acks ackFrameSource, encLevel protocol.EncryptionLevel) {
	if r, ok := acks.(ackRequeuer); ok {
		r.RequeueAck(encLevel)
	}
}

// fitAckFrame trims the oldest ACK ranges from ack until its wire length fits
// within maxLen, keeping at least the most recent range (AckRanges[0]).
// Returns (nil, 0) if even a single-range ACK cannot fit.
func fitAckFrame(ack *wire.AckFrame, maxLen protocol.ByteCount, v protocol.Version) (*wire.AckFrame, protocol.ByteCount) {
	for {
		ackLen := ack.Length(v)
		if ackLen <= maxLen {
			return ack, ackLen
		}
		if len(ack.AckRanges) <= 1 {
			return nil, 0
		}
		ack.AckRanges = ack.AckRanges[:len(ack.AckRanges)-1]
	}
}

func (p *packetPacker) maybeGetCryptoPacket(
	maxPacketSize protocol.ByteCount,
	encLevel protocol.EncryptionLevel,
	now time.Time,
	onlyAck, ackAllowed bool,
	v protocol.Version,
) (*wire.ExtendedHeader, payload) {
	if p.minLongHeaderPacketLength(encLevel) > maxPacketSize {
		return nil, payload{}
	}
	if onlyAck {
		if ack := p.acks.GetAckFrame(encLevel, now, true); ack != nil {
			hdr := p.getLongHeader(encLevel, v)
			hdrLen := hdr.GetLength(v)
			minPayload := max(protocol.ByteCount(1), 4-protocol.ByteCount(hdr.PacketNumberLen))
			if hdrLen+minPayload > maxPacketSize {
				requeueAck(p.acks, encLevel)
				return nil, payload{}
			}
			fittedAck, ackLen := fitAckFrame(ack, maxPacketSize-hdrLen, v)
			if fittedAck == nil {
				requeueAck(p.acks, encLevel)
				return nil, payload{}
			}
			pl := payload{
				ack:    fittedAck,
				length: ackLen,
			}
			if p.longHeaderPacketLength(hdr, pl, v) > maxPacketSize {
				requeueAck(p.acks, encLevel)
				return nil, payload{}
			}
			return hdr, pl
		}
		return nil, payload{}
	}

	// The initial crypto stream may have to split the ClientHello (scrambling),
	// so ask it for data and pop frames through function values instead of
	// through a single *cryptoStream.
	var hasCryptoData func() bool
	var popCryptoFrame func(maxLen protocol.ByteCount) *wire.CryptoFrame
	var handler ackhandler.FrameHandler
	var hasRetransmission bool
	//nolint:exhaustive // Initial and Handshake are the only two encryption levels here.
	switch encLevel {
	case protocol.EncryptionInitial:
		hasCryptoData = p.initialStream.HasData
		popCryptoFrame = p.initialStream.PopCryptoFrame
		handler = p.retransmissionQueue.InitialAckHandler()
		hasRetransmission = p.retransmissionQueue.HasInitialData()
	case protocol.EncryptionHandshake:
		hasCryptoData = p.handshakeStream.HasData
		popCryptoFrame = p.handshakeStream.PopCryptoFrame
		handler = p.retransmissionQueue.HandshakeAckHandler()
		hasRetransmission = p.retransmissionQueue.HasHandshakeData()
	}

	var ack *wire.AckFrame
	if ackAllowed {
		ack = p.acks.GetAckFrame(encLevel, now, !hasRetransmission && !hasCryptoData())
	}
	if !hasCryptoData() && !hasRetransmission && ack == nil {
		// nothing to send
		return nil, payload{}
	}

	hdr := p.getLongHeader(encLevel, v)
	hdrLen := hdr.GetLength(v)
	minPayload := max(protocol.ByteCount(1), 4-protocol.ByteCount(hdr.PacketNumberLen))
	if hdrLen+minPayload > maxPacketSize {
		if ack != nil {
			requeueAck(p.acks, encLevel)
		}
		return nil, payload{}
	}

	origMaxPacketSize := maxPacketSize
	maxPacketSize -= hdrLen
	var pl payload
	if ack != nil {
		if fittedAck, ackLen := fitAckFrame(ack, maxPacketSize, v); fittedAck != nil {
			pl.ack = fittedAck
			pl.length = ackLen
			maxPacketSize -= ackLen
		} else {
			requeueAck(p.acks, encLevel)
		}
	}
	if hasRetransmission {
		for maxPacketSize > 0 {
			var f ackhandler.Frame
			//nolint:exhaustive // 0-RTT packets can't contain any retransmissions
			switch encLevel {
			case protocol.EncryptionInitial:
				f.Frame = p.retransmissionQueue.GetInitialFrame(maxPacketSize, v)
				f.Handler = p.retransmissionQueue.InitialAckHandler()
			case protocol.EncryptionHandshake:
				f.Frame = p.retransmissionQueue.GetHandshakeFrame(maxPacketSize, v)
				f.Handler = p.retransmissionQueue.HandshakeAckHandler()
			}
			if f.Frame == nil {
				break
			}
			pl.frames = append(pl.frames, f)
			frameLen := f.Frame.Length(v)
			pl.length += frameLen
			maxPacketSize -= frameLen
		}
	} else {
		for maxPacketSize > 0 && hasCryptoData() {
			cf := popCryptoFrame(maxPacketSize)
			if cf == nil {
				break
			}
			pl.frames = append(pl.frames, ackhandler.Frame{Frame: cf, Handler: handler})
			pl.length += cf.Length(v)
			maxPacketSize -= cf.Length(v)
		}
	}
	if pl.length == 0 || p.longHeaderPacketLength(hdr, pl, v) > origMaxPacketSize {
		return nil, payload{}
	}
	return hdr, pl
}

func (p *packetPacker) maybeGetAppDataPacketFor0RTT(
	sealer sealer,
	maxPacketSize protocol.ByteCount,
	sizeCapped bool,
	now time.Time,
	v protocol.Version,
) (*wire.ExtendedHeader, payload) {
	if p.perspective != protocol.PerspectiveClient {
		return nil, payload{}
	}

	hdr := p.getLongHeader(protocol.Encryption0RTT, v)
	maxPayloadSize := maxPacketSize - hdr.GetLength(v) - protocol.ByteCount(sealer.Overhead())
	return hdr, p.maybeGetAppDataPacket(maxPayloadSize, false, false, sizeCapped, now, v)
}

func (p *packetPacker) maybeGetShortHeaderPacket(
	sealer handshake.ShortHeaderSealer,
	hdrLen, maxPacketSize protocol.ByteCount,
	onlyAck, ackAllowed, sizeCapped bool,
	now time.Time,
	v protocol.Version,
) payload {
	maxPayloadSize := maxPacketSize - hdrLen - protocol.ByteCount(sealer.Overhead())
	return p.maybeGetAppDataPacket(maxPayloadSize, onlyAck, ackAllowed, sizeCapped, now, v)
}

func (p *packetPacker) maybeGetAppDataPacket(
	maxPayloadSize protocol.ByteCount,
	onlyAck, ackAllowed, sizeCapped bool,
	now time.Time,
	v protocol.Version,
) payload {
	if maxPayloadSize <= 0 {
		return payload{}
	}
	pl := p.composeNextPacket(maxPayloadSize, onlyAck, ackAllowed, sizeCapped, now, v)

	// check if we have anything to send.
	// A queued DATAGRAM counts as something to send even though it no longer
	// rides in the retained frame list -- and it makes the packet
	// ack-eliciting, so the non-ack-eliciting-ACK counter resets.
	if pl.datagram != nil {
		p.numNonAckElicitingAcks = 0
		return pl
	}
	if len(pl.frames) == 0 && len(pl.streamFrames) == 0 {
		if pl.ack == nil {
			return payload{}
		}
		// the packet only contains an ACK
		if p.numNonAckElicitingAcks >= protocol.MaxNonAckElicitingAcks {
			// pl.frames is nil on this path (composeNextPacket returned before
			// taking a slice from the pool), so appending would allocate a
			// fresh cap-1 slice that then pollutes framesPool on release —
			// undersized entries make every later GetFrames append reallocate.
			// Take a properly sized slice from the pool instead, like the other
			// frame paths. PingFrame is stateless (zero fields, never mutated),
			// so one shared instance serves every ping.
			if pl.frames == nil {
				pl.frames = ackhandler.GetFrames()
			}
			pl.frames = append(pl.frames, ackhandler.Frame{Frame: sharedPingFrame})
			pl.length += sharedPingFrame.Length(v)
			p.numNonAckElicitingAcks = 0
		} else {
			p.numNonAckElicitingAcks++
		}
	} else {
		p.numNonAckElicitingAcks = 0
	}
	return pl
}

func (p *packetPacker) composeNextPacket(
	maxFrameSize protocol.ByteCount,
	onlyAck, ackAllowed, sizeCapped bool,
	now time.Time,
	v protocol.Version,
) payload {
	if onlyAck {
		if ack := p.acks.GetAckFrame(protocol.Encryption1RTT, now, true); ack != nil {
			return payload{ack: ack, length: ack.Length(v)}
		}
		return payload{}
	}

	hasData := p.framer.HasData()
	hasRetransmission := p.retransmissionQueue.HasAppData()

	var hasAck bool
	var pl payload
	if ackAllowed {
		if ack := p.acks.GetAckFrame(protocol.Encryption1RTT, now, !hasRetransmission && !hasData); ack != nil {
			pl.ack = ack
			pl.length += ack.Length(v)
			hasAck = true
		}
	}

	if p.datagramQueue != nil {
		if f := p.datagramQueue.Peek(); f != nil {
			size := f.Length(v)
			if size <= maxFrameSize-pl.length { // DATAGRAM frame fits
				pl.datagram = f
				pl.length += size
				p.datagramQueue.Pop()
			} else if !hasAck && !sizeCapped {
				// The DATAGRAM frame doesn't fit, and the packet doesn't contain an ACK,
				// and the packet size wasn't artificially capped by an in-progress GSO batch
				// or a coalesced Initial/Handshake packet.
				// Discard this frame. There's no point in retrying this in the next packet,
				// as it's unlikely that the available packet size will increase.
				// The frame was dropped, never packed: return it to the pool.
				wire.PutDatagramFrame(f)
				p.datagramQueue.Pop()
			}
			// If the DATAGRAM frame was too large because the packet contained an ACK
			// or because maxFrameSize was capped to the current GSO segment size or
			// coalesced packet remainder, we'll try to send it out later at full maxPacketSize.
		}
	}

	if hasAck && !hasData && !hasRetransmission {
		return pl
	}

	if hasRetransmission {
		for {
			remainingLen := maxFrameSize - pl.length
			if remainingLen == 0 {
				break
			}
			f := p.retransmissionQueue.GetAppDataFrame(remainingLen, v)
			if f == nil {
				break
			}
			if pl.frames == nil {
				pl.frames = ackhandler.GetFrames()
			}
			pl.frames = append(pl.frames, ackhandler.Frame{Frame: f, Handler: p.retransmissionQueue.AppDataAckHandler()})
			pl.length += f.Length(v)
		}
	}

	if hasData {
		var lengthAdded protocol.ByteCount
		startLen := len(pl.frames)
		// pl.frames and pl.streamFrames are acquired lazily inside framer.Append
		// only when frames of the respective kind are actually added.
		pl.frames, pl.streamFrames, lengthAdded = p.framer.Append(pl.frames, pl.streamFrames, maxFrameSize-pl.length, now, v)
		pl.length += lengthAdded
		// add handlers for the control frames that were added
		for i := startLen; i < len(pl.frames); i++ {
			if pl.frames[i].Handler != nil {
				continue
			}
			switch pl.frames[i].Frame.(type) {
			case *wire.PathChallengeFrame, *wire.PathResponseFrame:
				// Path probing is currently not supported, therefore we don't need to set the OnAcked callback yet.
				// PATH_CHALLENGE and PATH_RESPONSE are never retransmitted.
			default:
				pl.frames[i].Handler = p.retransmissionQueue.AppDataAckHandler()
			}
		}
	}
	return pl
}

func (p *packetPacker) MaybePackProbePacket(
	encLevel protocol.EncryptionLevel,
	maxPacketSize protocol.ByteCount,
	now time.Time,
	v protocol.Version,
) (*coalescedPacket, error) {
	if encLevel == protocol.Encryption1RTT {
		s, err := p.cryptoSetup.Get1RTTSealer()
		if err != nil {
			return nil, err
		}
		kp := s.KeyPhase()
		connID := p.getDestConnID()
		pn, pnLen := p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
		hdrLen := wire.ShortHeaderLen(connID, pnLen)
		pl := p.maybeGetAppDataPacket(maxPacketSize-protocol.ByteCount(s.Overhead())-hdrLen, false, true, false, now, v)
		if pl.length == 0 {
			return nil, nil
		}
		buffer := getPacketBuffer()
		packet := &coalescedPacket{buffer: buffer}
		shp, err := p.appendShortHeaderPacket(buffer, connID, pn, pnLen, kp, pl, 0, maxPacketSize, s, false, v)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		packet.shortHdrPacket = &shp
		return packet, nil
	}

	var sealer handshake.LongHeaderSealer
	//nolint:exhaustive // Probe packets are never sent for 0-RTT.
	switch encLevel {
	case protocol.EncryptionInitial:
		var err error
		sealer, err = p.cryptoSetup.GetInitialSealer()
		if err != nil {
			return nil, err
		}
	case protocol.EncryptionHandshake:
		var err error
		sealer, err = p.cryptoSetup.GetHandshakeSealer()
		if err != nil {
			return nil, err
		}
	default:
		panic("unknown encryption level")
	}
	hdr, pl := p.maybeGetCryptoPacket(maxPacketSize-protocol.ByteCount(sealer.Overhead()), encLevel, now, false, true, v)
	if pl.length == 0 {
		return nil, nil
	}
	buffer := getPacketBuffer()
	packet := &coalescedPacket{buffer: buffer}
	size := p.longHeaderPacketLength(hdr, pl, v) + protocol.ByteCount(sealer.Overhead())
	var padding protocol.ByteCount
	if encLevel == protocol.EncryptionInitial {
		padding = p.initialPaddingLen(pl.frames, size, maxPacketSize)
	}

	longHdrPacket, err := p.appendLongHeaderPacket(buffer, hdr, pl, padding, encLevel, sealer, v)
	if err != nil {
		buffer.Release()
		return nil, err
	}
	packet.longHdrPackets = []*longHeaderPacket{longHdrPacket}
	return packet, nil
}

func (p *packetPacker) PackMTUProbePacket(ping ackhandler.Frame, size protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *packetBuffer, error) {
	pl := payload{
		frames: append(ackhandler.GetFrames(), ping),
		length: ping.Frame.Length(v),
	}
	buffer := getPacketBuffer()
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		ackhandler.PutFrames(pl.frames)
		buffer.Release()
		return shortHeaderPacket{}, nil, err
	}
	connID := p.getDestConnID()
	pn, pnLen := p.pnManager.PeekPacketNumber(protocol.Encryption1RTT)
	padding := size - p.shortHeaderPacketLength(connID, pnLen, pl) - protocol.ByteCount(s.Overhead())
	kp := s.KeyPhase()
	packet, err := p.appendShortHeaderPacket(buffer, connID, pn, pnLen, kp, pl, padding, size, s, true, v)
	if err != nil {
		ackhandler.PutFrames(pl.frames)
		buffer.Release()
		return shortHeaderPacket{}, nil, err
	}
	return packet, buffer, nil
}

func (p *packetPacker) getLongHeader(encLevel protocol.EncryptionLevel, v protocol.Version) *wire.ExtendedHeader {
	pn, pnLen := p.pnManager.PeekPacketNumber(encLevel)
	hdr := &wire.ExtendedHeader{
		PacketNumber:    pn,
		PacketNumberLen: pnLen,
	}
	hdr.Version = v
	hdr.SrcConnectionID = p.srcConnID
	hdr.DestConnectionID = p.getDestConnID()

	//nolint:exhaustive // 1-RTT packets are not long header packets.
	switch encLevel {
	case protocol.EncryptionInitial:
		hdr.Type = protocol.PacketTypeInitial
		hdr.Token = p.token
	case protocol.EncryptionHandshake:
		hdr.Type = protocol.PacketTypeHandshake
	case protocol.Encryption0RTT:
		hdr.Type = protocol.PacketType0RTT
	}
	return hdr
}

func (p *packetPacker) appendLongHeaderPacket(buffer *packetBuffer, header *wire.ExtendedHeader, pl payload, padding protocol.ByteCount, encLevel protocol.EncryptionLevel, sealer sealer, v protocol.Version) (*longHeaderPacket, error) {
	var paddingLen protocol.ByteCount
	pnLen := protocol.ByteCount(header.PacketNumberLen)
	if pl.length < 4-pnLen {
		paddingLen = 4 - pnLen - pl.length
	}
	paddingLen += padding
	header.Length = pnLen + protocol.ByteCount(sealer.Overhead()) + pl.length + paddingLen

	startLen := len(buffer.Data)
	expectedSize := header.GetLength(v) + pl.length + paddingLen + protocol.ByteCount(sealer.Overhead())
	if protocol.ByteCount(startLen)+expectedSize > protocol.ByteCount(buffer.Cap()) {
		if pl.datagram != nil {
			wire.PutDatagramFrame(pl.datagram)
			pl.datagram = nil
		}
		return nil, fmt.Errorf("PacketPacker BUG: long header packet too large (%d bytes, buffer cap %d bytes)", protocol.ByteCount(startLen)+expectedSize, buffer.Cap())
	}
	raw := buffer.Data[startLen:]
	raw, err := header.Append(raw, v)
	if err != nil {
		return nil, err
	}
	payloadOffset := protocol.ByteCount(len(raw))

	raw, pl, err = p.appendPacketPayload(raw, pl, paddingLen, v)
	if err != nil {
		return nil, err
	}
	if protocol.ByteCount(startLen+len(raw)+sealer.Overhead()) > buffer.Cap() {
		return nil, fmt.Errorf("PacketPacker BUG: long header packet too large (%d bytes, buffer cap %d bytes)", startLen+len(raw)+sealer.Overhead(), buffer.Cap())
	}
	raw = p.encryptPacket(raw, sealer, header.PacketNumber, payloadOffset, pnLen)
	buffer.Data = buffer.Data[:startLen+len(raw)]

	if pn := p.pnManager.PopPacketNumber(encLevel); pn != header.PacketNumber {
		return nil, fmt.Errorf("packetPacker BUG: Peeked and Popped packet numbers do not match: expected %d, got %d", pn, header.PacketNumber)
	}
	return &longHeaderPacket{
		header:       header,
		ack:          pl.ack,
		frames:       pl.frames,
		streamFrames: pl.streamFrames,
		ackEliciting: pl.ackEliciting,
		length:       protocol.ByteCount(len(raw)),
	}, nil
}

func (p *packetPacker) appendShortHeaderPacket(
	buffer *packetBuffer,
	connID protocol.ConnectionID,
	pn protocol.PacketNumber,
	pnLen protocol.PacketNumberLen,
	kp protocol.KeyPhaseBit,
	pl payload,
	padding, maxPacketSize protocol.ByteCount,
	sealer sealer,
	isMTUProbePacket bool,
	v protocol.Version,
) (shortHeaderPacket, error) {
	var paddingLen protocol.ByteCount
	if pl.length < 4-protocol.ByteCount(pnLen) {
		paddingLen = 4 - protocol.ByteCount(pnLen) - pl.length
	}
	paddingLen += padding

	startLen := len(buffer.Data)
	raw := buffer.Data[startLen:]
	raw, err := wire.AppendShortHeader(raw, connID, pn, pnLen, kp)
	if err != nil {
		return shortHeaderPacket{}, err
	}
	payloadOffset := protocol.ByteCount(len(raw))

	raw, pl, err = p.appendPacketPayload(raw, pl, paddingLen, v)
	if err != nil {
		return shortHeaderPacket{}, err
	}
	if !isMTUProbePacket {
		if size := protocol.ByteCount(len(raw) + sealer.Overhead()); size > maxPacketSize {
			return shortHeaderPacket{}, fmt.Errorf("PacketPacker BUG: packet too large (%d bytes, allowed %d bytes)", size, maxPacketSize)
		}
	}
	if protocol.ByteCount(startLen+len(raw)+sealer.Overhead()) > buffer.Cap() {
		return shortHeaderPacket{}, fmt.Errorf("PacketPacker BUG: packet too large (%d bytes, buffer cap %d bytes)", startLen+len(raw)+sealer.Overhead(), buffer.Cap())
	}
	raw = p.encryptPacket(raw, sealer, pn, payloadOffset, protocol.ByteCount(pnLen))
	buffer.Data = buffer.Data[:startLen+len(raw)]

	if newPN := p.pnManager.PopPacketNumber(protocol.Encryption1RTT); newPN != pn {
		return shortHeaderPacket{}, fmt.Errorf("packetPacker BUG: Peeked and Popped packet numbers do not match: expected %d, got %d", pn, newPN)
	}
	return shortHeaderPacket{
		PacketNumber:         pn,
		PacketNumberLen:      pnLen,
		KeyPhase:             kp,
		StreamFrames:         pl.streamFrames,
		Frames:               pl.frames,
		Ack:                  pl.ack,
		Length:               protocol.ByteCount(len(raw)),
		DestConnID:           connID,
		IsPathMTUProbePacket: isMTUProbePacket,
		AckEliciting:         pl.ackEliciting,
	}, nil
}

// appendPacketPayload serializes the payload of a packet into the raw byte slice.
// It modifies the order of payload.frames.
func (p *packetPacker) appendPacketPayload(raw []byte, pl payload, paddingLen protocol.ByteCount, v protocol.Version) ([]byte, payload, error) {
	payloadOffset := len(raw)
	if pl.ack != nil {
		var err error
		raw, err = pl.ack.Append(raw, v)
		if err != nil {
			if pl.datagram != nil {
				wire.PutDatagramFrame(pl.datagram)
				pl.datagram = nil
			}
			return nil, pl, err
		}
	}
	if paddingLen > 0 {
		pad := int(paddingLen)
		if cap(raw)-len(raw) >= pad {
			start := len(raw)
			raw = raw[:start+pad]
			clear(raw[start:])
		} else {
			raw = append(raw, make([]byte, pad)...)
		}
	}
	// Randomize the order of the control frames.
	// This makes sure that the receiver doesn't rely on the order in which frames are packed.
	if len(pl.frames) > 1 {
		p.rand.Shuffle(len(pl.frames), func(i, j int) { pl.frames[i], pl.frames[j] = pl.frames[j], pl.frames[i] })
	}
	// The ack-eliciting flag must be derived before the datagram is pooled:
	// it no longer rides in the retained frame list, and it is the one
	// property of a DATAGRAM frame the sent-packet history still needs.
	pl.ackEliciting = pl.datagram != nil || len(pl.streamFrames) > 0 || ackhandler.HasAckElicitingFrames(pl.frames)
	for _, f := range pl.frames {
		var err error
		raw, err = f.Frame.Append(raw, v)
		if err != nil {
			if pl.datagram != nil {
				wire.PutDatagramFrame(pl.datagram)
				pl.datagram = nil
			}
			return nil, pl, err
		}
	}
	if pl.datagram != nil {
		var err error
		raw, err = pl.datagram.Append(raw, v)
		if err != nil {
			wire.PutDatagramFrame(pl.datagram)
			pl.datagram = nil
			return nil, pl, err
		}
		// Send-side DATAGRAM frames are pooled (see connection.SendDatagram):
		// the payload has been serialized into the packet buffer, so the
		// frame -- and its Data buffer -- can return to the pool here. It is
		// deliberately NOT retained by the sent-packet history (never
		// retransmitted, RFC 9221), so nothing reads it afterwards. When
		// tracing or debug logging is enabled, hand them an owned snapshot.
		if p.frameContentTracing {
			cp := *pl.datagram
			cp.Data = make([]byte, len(pl.datagram.Data))
			copy(cp.Data, pl.datagram.Data)
			if pl.frames == nil {
				pl.frames = ackhandler.GetFrames()
			}
			pl.frames = append(pl.frames, ackhandler.Frame{Frame: &cp})
		}
		wire.PutDatagramFrame(pl.datagram)
		pl.datagram = nil
	}
	for _, f := range pl.streamFrames {
		var err error
		raw, err = f.Frame.Append(raw, v)
		if err != nil {
			return nil, pl, err
		}
	}

	if payloadSize := protocol.ByteCount(len(raw)-payloadOffset) - paddingLen; payloadSize != pl.length {
		return nil, pl, fmt.Errorf("PacketPacker BUG: payload size inconsistent (expected %d, got %d bytes)", pl.length, payloadSize)
	}
	return raw, pl, nil
}

func (p *packetPacker) encryptPacket(raw []byte, sealer sealer, pn protocol.PacketNumber, payloadOffset, pnLen protocol.ByteCount) []byte {
	_ = sealer.Seal(raw[payloadOffset:payloadOffset], raw[payloadOffset:], pn, raw[:payloadOffset])
	raw = raw[:len(raw)+sealer.Overhead()]
	// apply header protection
	pnOffset := payloadOffset - pnLen
	sealer.EncryptHeader(raw[pnOffset+4:pnOffset+4+16], &raw[0], raw[pnOffset:payloadOffset])
	return raw
}

func (p *packetPacker) SetToken(token []byte) {
	p.token = token
}
