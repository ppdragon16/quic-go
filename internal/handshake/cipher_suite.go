package handshake

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"

	utls "github.com/refraction-networking/utls"

	"golang.org/x/crypto/chacha20poly1305"
)

// These cipher suite implementations are copied from the standard library crypto/tls package.

const aeadNonceLength = 12

type cipherSuite struct {
	ID     uint16
	Hash   crypto.Hash
	KeyLen int
	AEAD   func(key, nonceMask []byte) *xorNonceAEAD
}

func (s cipherSuite) IVLen() int { return aeadNonceLength }

func getCipherSuite(id uint16) *cipherSuite {
	switch id {
	case utls.TLS_AES_128_GCM_SHA256:
		return &cipherSuite{ID: utls.TLS_AES_128_GCM_SHA256, Hash: crypto.SHA256, KeyLen: 16, AEAD: aeadAESGCMTLS13}
	case utls.TLS_CHACHA20_POLY1305_SHA256:
		return &cipherSuite{ID: utls.TLS_CHACHA20_POLY1305_SHA256, Hash: crypto.SHA256, KeyLen: 32, AEAD: aeadChaCha20Poly1305}
	case utls.TLS_AES_256_GCM_SHA384:
		return &cipherSuite{ID: utls.TLS_AES_256_GCM_SHA384, Hash: crypto.SHA384, KeyLen: 32, AEAD: aeadAESGCMTLS13}
	default:
		panic(fmt.Sprintf("unknown cypher suite: %d", id))
	}
}

func aeadAESGCMTLS13(key, nonceMask []byte) *xorNonceAEAD {
	if len(nonceMask) != aeadNonceLength {
		panic("tls: internal error: wrong nonce length")
	}
	aes, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(aes)
	if err != nil {
		panic(err)
	}

	ret := &xorNonceAEAD{
		nonceMaskTail: binary.BigEndian.Uint64(nonceMask[4:]),
		aead:          aead,
	}
	copy(ret.nonceMask[:], nonceMask)
	copy(ret.workNonce[:4], nonceMask[:4])
	return ret
}

func aeadChaCha20Poly1305(key, nonceMask []byte) *xorNonceAEAD {
	if len(nonceMask) != aeadNonceLength {
		panic("tls: internal error: wrong nonce length")
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}

	ret := &xorNonceAEAD{
		nonceMaskTail: binary.BigEndian.Uint64(nonceMask[4:]),
		aead:          aead,
	}
	copy(ret.nonceMask[:], nonceMask)
	copy(ret.workNonce[:4], nonceMask[:4])
	return ret
}

// xorNonceAEAD wraps an AEAD by XORing in a fixed pattern to the nonce
// before each call.
type xorNonceAEAD struct {
	nonceMask     [aeadNonceLength]byte
	nonceMaskTail uint64 // big-endian view of nonceMask[4:12] for fast PN XOR
	workNonce     [aeadNonceLength]byte
	aead          cipher.AEAD
}

func (f *xorNonceAEAD) NonceSize() int        { return 8 } // 64-bit sequence number
func (f *xorNonceAEAD) Overhead() int         { return f.aead.Overhead() }
func (f *xorNonceAEAD) explicitNonceLen() int { return 0 }

func (f *xorNonceAEAD) Seal(out, nonce, plaintext, additionalData []byte) []byte {
	v := binary.LittleEndian.Uint64(f.nonceMask[4:]) ^ binary.LittleEndian.Uint64(nonce)
	binary.LittleEndian.PutUint64(f.workNonce[4:], v)
	return f.aead.Seal(out, f.workNonce[:], plaintext, additionalData)
}

func (f *xorNonceAEAD) Open(out, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	v := binary.LittleEndian.Uint64(f.nonceMask[4:]) ^ binary.LittleEndian.Uint64(nonce)
	binary.LittleEndian.PutUint64(f.workNonce[4:], v)
	return f.aead.Open(out, f.workNonce[:], ciphertext, additionalData)
}

// SealPN seals with a QUIC packet number directly, avoiding intermediate
// big-endian nonceBuf encode/decode round-trips.
func (f *xorNonceAEAD) SealPN(out []byte, pn uint64, plaintext, additionalData []byte) []byte {
	binary.BigEndian.PutUint64(f.workNonce[4:], f.nonceMaskTail^pn)
	return f.aead.Seal(out, f.workNonce[:], plaintext, additionalData)
}

// OpenPN opens with a QUIC packet number directly, avoiding intermediate
// big-endian nonceBuf encode/decode round-trips.
func (f *xorNonceAEAD) OpenPN(out []byte, pn uint64, ciphertext, additionalData []byte) ([]byte, error) {
	binary.BigEndian.PutUint64(f.workNonce[4:], f.nonceMaskTail^pn)
	return f.aead.Open(out, f.workNonce[:], ciphertext, additionalData)
}
