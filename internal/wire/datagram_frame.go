package wire

import (
	"io"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/quicvarint"
)

// MaxDatagramSize is the maximum size of a DATAGRAM frame (RFC 9221) that this
// endpoint accepts, and is advertised as the max_datagram_frame_size transport
// parameter. 1400 fits a 1452-byte packet (MaxPacketBufferSize) with the QUIC
// header, the frame header and the HTTP/3 datagram quarter-stream-id prefix,
// leaving the payload headroom a masque/CONNECT-UDP tunnel needs to relay the
// inner connection's post-handshake datagrams (1200 here silently dropped
// every >1200-byte datagram a peer sent us, which broke h3 over masque
// tunnels).
var MaxDatagramSize protocol.ByteCount = 1424

// A DatagramFrame is a DATAGRAM frame
type DatagramFrame struct {
	DataLenPresent bool
	Data           []byte

	// putBack marks that the frame has been returned to datagramFramePool and
	// must not be returned again until it is re-acquired via GetDatagramFrame.
	// Like packetBuffer.refCount it does not support concurrent use. A second
	// PutDatagramFrame without an intervening GetDatagramFrame is a
	// double-put: the same frame (and its Data buffer) would be pooled twice
	// and could be handed to two connections, corrupting each other's data.
	// PutDatagramFrame panics on it instead of letting the corruption go
	// silent.
	putBack bool
}

// parseDatagramFrame parses a DATAGRAM frame into the caller-provided struct f.
// f.Data aliases the input slice b (zero copy); callers must consume or copy it
// before the underlying packet buffer is recycled or the parser is reused.
func parseDatagramFrame(f *DatagramFrame, b []byte, typ uint64, _ protocol.Version) (int, error) {
	startLen := len(b)
	f.DataLenPresent = typ&0x1 > 0

	var length uint64
	if f.DataLenPresent {
		var err error
		var l int
		length, l, err = quicvarint.Parse(b)
		if err != nil {
			return 0, replaceUnexpectedEOF(err)
		}
		b = b[l:]
		if length > uint64(len(b)) {
			return 0, io.EOF
		}
	} else {
		length = uint64(len(b))
	}
	if length > 0 {
		f.Data = b[:length]
	} else {
		f.Data = nil
	}
	return startLen - len(b) + int(length), nil
}

func (f *DatagramFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	typ := uint8(0x30)
	if f.DataLenPresent {
		typ ^= 0b1
	}
	b = append(b, typ)
	if f.DataLenPresent {
		b = quicvarint.Append(b, uint64(len(f.Data)))
	}
	b = append(b, f.Data...)
	return b, nil
}

// MaxDataLen returns the maximum data length
func (f *DatagramFrame) MaxDataLen(maxSize protocol.ByteCount, version protocol.Version) protocol.ByteCount {
	headerLen := protocol.ByteCount(1)
	if f.DataLenPresent {
		// pretend that the data size will be 1 bytes
		// if it turns out that varint encoding the length will consume 2 bytes, we need to adjust the data length afterwards
		headerLen++
	}
	if headerLen > maxSize {
		return 0
	}
	maxDataLen := maxSize - headerLen
	if f.DataLenPresent && quicvarint.Len(uint64(maxDataLen)) != 1 {
		maxDataLen--
	}
	return maxDataLen
}

// Length of a written frame
func (f *DatagramFrame) Length(_ protocol.Version) protocol.ByteCount {
	length := 1 + protocol.ByteCount(len(f.Data))
	if f.DataLenPresent {
		length += protocol.ByteCount(quicvarint.Len(uint64(len(f.Data))))
	}
	return length
}
