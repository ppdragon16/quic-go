package handshake

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"math/bits"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/quic-go/internal/protocol"
)

type headerProtector interface {
	EncryptHeader(sample []byte, firstByte *byte, hdrBytes []byte)
	DecryptHeader(sample []byte, firstByte *byte, hdrBytes []byte)
}

func hkdfHeaderProtectionLabel(v protocol.Version) string {
	if v == protocol.Version2 {
		return "quicv2 hp"
	}
	return "quic hp"
}

func newHeaderProtector(suite *cipherSuite, trafficSecret []byte, isLongHeader bool, v protocol.Version) headerProtector {
	hkdfLabel := hkdfHeaderProtectionLabel(v)
	switch suite.ID {
	case utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384:
		return newAESHeaderProtector(suite, trafficSecret, isLongHeader, hkdfLabel)
	case utls.TLS_CHACHA20_POLY1305_SHA256:
		return newChaChaHeaderProtector(suite, trafficSecret, isLongHeader, hkdfLabel)
	default:
		panic(fmt.Sprintf("Invalid cipher suite id: %d", suite.ID))
	}
}

type aesHeaderProtector struct {
	mask         [16]byte // AES always has a 16 byte block size
	block        cipher.Block
	isLongHeader bool
}

var _ headerProtector = &aesHeaderProtector{}

func newAESHeaderProtector(suite *cipherSuite, trafficSecret []byte, isLongHeader bool, hkdfLabel string) headerProtector {
	hpKey := hkdfExpandLabel(suite.Hash, trafficSecret, []byte{}, hkdfLabel, suite.KeyLen)
	block, err := aes.NewCipher(hpKey)
	if err != nil {
		panic(fmt.Sprintf("error creating new AES cipher: %s", err))
	}
	return &aesHeaderProtector{
		block:        block,
		isLongHeader: isLongHeader,
	}
}

func (p *aesHeaderProtector) DecryptHeader(sample []byte, firstByte *byte, hdrBytes []byte) {
	p.apply(sample, firstByte, hdrBytes)
}

func (p *aesHeaderProtector) EncryptHeader(sample []byte, firstByte *byte, hdrBytes []byte) {
	p.apply(sample, firstByte, hdrBytes)
}

func (p *aesHeaderProtector) apply(sample []byte, firstByte *byte, hdrBytes []byte) {
	if len(sample) != len(p.mask) {
		panic("invalid sample size")
	}
	p.block.Encrypt(p.mask[:], sample)
	if p.isLongHeader {
		*firstByte ^= p.mask[0] & 0xf
	} else {
		*firstByte ^= p.mask[0] & 0x1f
	}
	for i := range hdrBytes {
		hdrBytes[i] ^= p.mask[i+1]
	}
}

type chachaHeaderProtector struct {
	key          [8]uint32
	isLongHeader bool
}

var _ headerProtector = &chachaHeaderProtector{}

func newChaChaHeaderProtector(suite *cipherSuite, trafficSecret []byte, isLongHeader bool, hkdfLabel string) headerProtector {
	hpKey := hkdfExpandLabel(suite.Hash, trafficSecret, []byte{}, hkdfLabel, suite.KeyLen)

	p := &chachaHeaderProtector{
		isLongHeader: isLongHeader,
	}
	for i := range p.key {
		p.key[i] = binary.LittleEndian.Uint32(hpKey[i*4:])
	}
	return p
}

func (p *chachaHeaderProtector) DecryptHeader(sample []byte, firstByte *byte, hdrBytes []byte) {
	p.apply(sample, firstByte, hdrBytes)
}

func (p *chachaHeaderProtector) EncryptHeader(sample []byte, firstByte *byte, hdrBytes []byte) {
	p.apply(sample, firstByte, hdrBytes)
}

// apply computes the first 5 bytes of RFC 8439 ChaCha20 keystream directly on
// the stack with zero heap allocations (RFC 9001 section 5.4.4).
func (p *chachaHeaderProtector) apply(sample []byte, firstByte *byte, hdrBytes []byte) {
	if len(sample) != 16 {
		panic("invalid sample size")
	}

	const (
		c0 uint32 = 0x61707865
		c1 uint32 = 0x3320646e
		c2 uint32 = 0x79622d32
		c3 uint32 = 0x6b206574
	)

	x0, x1, x2, x3 := c0, c1, c2, c3
	x4, x5, x6, x7 := p.key[0], p.key[1], p.key[2], p.key[3]
	x8, x9, x10, x11 := p.key[4], p.key[5], p.key[6], p.key[7]
	x12 := binary.LittleEndian.Uint32(sample[0:4])
	x13 := binary.LittleEndian.Uint32(sample[4:8])
	x14 := binary.LittleEndian.Uint32(sample[8:12])
	x15 := binary.LittleEndian.Uint32(sample[12:16])

	for range 10 {
		// Column rounds
		x0 += x4; x12 = bits.RotateLeft32(x12^x0, 16)
		x8 += x12; x4 = bits.RotateLeft32(x4^x8, 12)
		x0 += x4; x12 = bits.RotateLeft32(x12^x0, 8)
		x8 += x12; x4 = bits.RotateLeft32(x4^x8, 7)

		x1 += x5; x13 = bits.RotateLeft32(x13^x1, 16)
		x9 += x13; x5 = bits.RotateLeft32(x5^x9, 12)
		x1 += x5; x13 = bits.RotateLeft32(x13^x1, 8)
		x9 += x13; x5 = bits.RotateLeft32(x5^x9, 7)

		x2 += x6; x14 = bits.RotateLeft32(x14^x2, 16)
		x10 += x14; x6 = bits.RotateLeft32(x6^x10, 12)
		x2 += x6; x14 = bits.RotateLeft32(x14^x2, 8)
		x10 += x14; x6 = bits.RotateLeft32(x6^x10, 7)

		x3 += x7; x15 = bits.RotateLeft32(x15^x3, 16)
		x11 += x15; x7 = bits.RotateLeft32(x7^x11, 12)
		x3 += x7; x15 = bits.RotateLeft32(x15^x3, 8)
		x11 += x15; x7 = bits.RotateLeft32(x7^x11, 7)

		// Diagonal rounds
		x0 += x5; x15 = bits.RotateLeft32(x15^x0, 16)
		x10 += x15; x5 = bits.RotateLeft32(x5^x10, 12)
		x0 += x5; x15 = bits.RotateLeft32(x15^x0, 8)
		x10 += x15; x5 = bits.RotateLeft32(x5^x10, 7)

		x1 += x6; x12 = bits.RotateLeft32(x12^x1, 16)
		x11 += x12; x6 = bits.RotateLeft32(x6^x11, 12)
		x1 += x6; x12 = bits.RotateLeft32(x12^x1, 8)
		x11 += x12; x6 = bits.RotateLeft32(x6^x11, 7)

		x2 += x7; x13 = bits.RotateLeft32(x13^x2, 16)
		x8 += x13; x7 = bits.RotateLeft32(x7^x8, 12)
		x2 += x7; x13 = bits.RotateLeft32(x13^x2, 8)
		x8 += x13; x7 = bits.RotateLeft32(x7^x8, 7)

		x3 += x4; x14 = bits.RotateLeft32(x14^x3, 16)
		x9 += x14; x4 = bits.RotateLeft32(x4^x9, 12)
		x3 += x4; x14 = bits.RotateLeft32(x14^x3, 8)
		x9 += x14; x4 = bits.RotateLeft32(x4^x9, 7)
	}

	w0 := x0 + c0
	w1 := x1 + c1
	var mask [5]byte
	binary.LittleEndian.PutUint32(mask[0:4], w0)
	mask[4] = byte(w1)

	if p.isLongHeader {
		*firstByte ^= mask[0] & 0xf
	} else {
		*firstByte ^= mask[0] & 0x1f
	}
	for i := range hdrBytes {
		hdrBytes[i] ^= mask[i+1]
	}
}
