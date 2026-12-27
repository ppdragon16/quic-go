package http3

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/quicvarint"
)

// FrameType is the frame type of a HTTP/3 frame
type FrameType uint64

type unknownFrameHandlerFunc func(FrameType, error) (processed bool, err error)

type frame interface{}

var errHijacked = errors.New("hijacked")

type frameParser struct {
	r                   io.Reader
	qr                  quicvarint.Reader
	conn                quic.Connection
	unknownFrameHandler unknownFrameHandlerFunc
	// dontSkipUnknown returns an unknownFrame instead of discarding unknown
	// frames. Used for the first frame on the control stream so a peer sending
	// an unknown frame before SETTINGS triggers H3_MISSING_SETTINGS (RFC 9114 §6.2.1).
	dontSkipUnknown bool

	// Reusable frame structs and byte counter returned/used by ParseNext to avoid
	// per-frame heap allocations on the streaming DATA/HEADERS read path. Callers
	// do not retain the returned pointer across subsequent ParseNext calls.
	cbr          countingByteReader
	hdrBuf       [9]byte
	dataFrame    dataFrame
	headersFrame headersFrame
}

func (p *frameParser) readHeader() (uint64, uint64, error) {
	// Read 2 bytes: byte 0 is the start of type, and if type is 1 byte (the
	// common HTTP/3 case for DATA/HEADERS/SETTINGS/etc.), byte 1 is the start
	// of length.
	n, err := io.ReadFull(p.r, p.hdrBuf[:2])
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return 0, 0, io.EOF
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, 0, io.ErrUnexpectedEOF
		}
		return 0, 0, err
	}
	tLen := 1 << (p.hdrBuf[0] >> 6)
	var t uint64
	var lFirst byte
	if tLen == 1 {
		t = uint64(p.hdrBuf[0])
		lFirst = p.hdrBuf[1]
	} else {
		// p.hdrBuf[0:2] already holds the first 2 bytes of t; read the remaining
		// (tLen - 2) bytes of t plus the first byte of l.
		rem := tLen - 1
		if _, err := io.ReadFull(p.r, p.hdrBuf[2:2+rem]); err != nil {
			if errors.Is(err, io.EOF) {
				return 0, 0, io.ErrUnexpectedEOF
			}
			return 0, 0, err
		}
		t, _, err = quicvarint.Parse(p.hdrBuf[:tLen])
		if err != nil {
			return 0, 0, err
		}
		lFirst = p.hdrBuf[tLen]
	}
	lLen := 1 << (lFirst >> 6)
	if lLen == 1 {
		return t, uint64(lFirst), nil
	}
	p.hdrBuf[0] = lFirst
	if _, err := io.ReadFull(p.r, p.hdrBuf[1:lLen]); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, 0, io.ErrUnexpectedEOF
		}
		return 0, 0, err
	}
	l, _, err := quicvarint.Parse(p.hdrBuf[:lLen])
	return t, l, err
}

func (p *frameParser) ParseNext() (frame, error) {
	for {
		var t, l uint64
		var err error
		if p.unknownFrameHandler == nil {
			t, l, err = p.readHeader()
			if err != nil {
				return nil, err
			}
		} else {
			if p.qr == nil {
				p.qr = quicvarint.NewReader(p.r)
			}
			p.cbr.ByteReader = p.qr
			p.cbr.Read = 0
			t, err = quicvarint.Read(&p.cbr)
			if err != nil {
				if errors.Is(err, io.EOF) && p.cbr.Read > 0 {
					err = io.ErrUnexpectedEOF
				}
				hijacked, herr := p.unknownFrameHandler(0, err)
				if herr != nil {
					return nil, herr
				}
				if hijacked {
					return nil, errHijacked
				}
				return nil, err
			}
			// Call the unknownFrameHandler for frames not defined in the HTTP/3 spec
			if t > 0xd {
				hijacked, herr := p.unknownFrameHandler(FrameType(t), nil)
				if herr != nil {
					return nil, herr
				}
				if hijacked {
					return nil, errHijacked
				}
				// If the unknownFrameHandler didn't process the frame, it is our responsibility to skip it.
			}
			l, err = quicvarint.Read(p.qr)
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil, io.ErrUnexpectedEOF
				}
				return nil, err
			}
		}

		switch t {
		case 0x0:
			p.dataFrame.Length = l
			return &p.dataFrame, nil
		case 0x1:
			p.headersFrame.Length = l
			return &p.headersFrame, nil
		case 0x4:
			return parseSettingsFrame(p.r, l)
		case 0x3: // CANCEL_PUSH
			return &cancelPushFrame{Length: l}, nil
		case 0x5: // PUSH_PROMISE
			return &pushPromiseFrame{Length: l}, nil
		case 0x7:
			if p.qr == nil {
				p.qr = quicvarint.NewReader(p.r)
			}
			return parseGoAwayFrame(p.qr, l)
		case 0xd: // MAX_PUSH_ID
			return &maxPushIDFrame{Length: l}, nil
		case 0x2, 0x6, 0x8, 0x9:
			p.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
			return nil, fmt.Errorf("http3: reserved frame type: %d", t)
		}
		if p.dontSkipUnknown {
			return &unknownFrame{Type: FrameType(t), Length: l}, nil
		}
		// skip over unknown frames
		skipR := p.r
		if p.qr != nil {
			skipR = p.qr
		}
		if _, err := io.CopyN(io.Discard, skipR, int64(l)); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}

type dataFrame struct {
	Length uint64
}

type cancelPushFrame struct {
	Length uint64
}

type pushPromiseFrame struct {
	Length uint64
}

type maxPushIDFrame struct {
	Length uint64
}

type unknownFrame struct {
	Type   FrameType
	Length uint64
}

func (f *dataFrame) Append(b []byte) []byte {
	b = quicvarint.Append(b, 0x0)
	return quicvarint.Append(b, f.Length)
}

type headersFrame struct {
	Length uint64
}

func (f *headersFrame) Append(b []byte) []byte {
	b = quicvarint.Append(b, 0x1)
	return quicvarint.Append(b, f.Length)
}

const (
	// Extended CONNECT, RFC 9220
	settingExtendedConnect = 0x8
	// HTTP Datagrams, RFC 9297
	settingDatagram = 0x33
)

type settingsFrame struct {
	Datagram        bool // HTTP Datagrams, RFC 9297
	ExtendedConnect bool // Extended CONNECT, RFC 9220

	Other map[uint64]uint64 // all settings that we don't explicitly recognize
}

type settingsError struct {
	err error
}

func (e settingsError) Error() string { return e.err.Error() }
func (e settingsError) Unwrap() error { return e.err }

func parseSettingsFrame(r io.Reader, l uint64) (*settingsFrame, error) {
	if l > 8*(1<<10) {
		return nil, fmt.Errorf("unexpected size for SETTINGS frame: %d", l)
	}
	buf := make([]byte, l)
	if _, err := io.ReadFull(r, buf); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	frame := &settingsFrame{}
	b := bytes.NewReader(buf)
	var readDatagram, readExtendedConnect bool
	for b.Len() > 0 {
		id, err := quicvarint.Read(b)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		val, err := quicvarint.Read(b)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}

		switch id {
		case 0x02, 0x03, 0x04, 0x05:
			// RFC 9114 §7.2.4.1: HTTP/2-only settings identifiers MUST be treated as H3_SETTINGS_ERROR.
			return nil, settingsError{err: fmt.Errorf("reserved HTTP/2 setting: %#x", id)}
		case settingExtendedConnect:
			if readExtendedConnect {
				return nil, settingsError{err: fmt.Errorf("duplicate setting: %d", id)}
			}
			readExtendedConnect = true
			if val != 0 && val != 1 {
				return nil, settingsError{err: fmt.Errorf("invalid value for SETTINGS_ENABLE_CONNECT_PROTOCOL: %d", val)}
			}
			frame.ExtendedConnect = val == 1
		case settingDatagram:
			if readDatagram {
				return nil, settingsError{err: fmt.Errorf("duplicate setting: %d", id)}
			}
			readDatagram = true
			if val != 0 && val != 1 {
				return nil, settingsError{err: fmt.Errorf("invalid value for SETTINGS_H3_DATAGRAM: %d", val)}
			}
			frame.Datagram = val == 1
		default:
			if _, ok := frame.Other[id]; ok {
				return nil, settingsError{err: fmt.Errorf("duplicate setting: %d", id)}
			}
			if frame.Other == nil {
				frame.Other = make(map[uint64]uint64)
			}
			frame.Other[id] = val
		}
	}
	return frame, nil
}

func (f *settingsFrame) Append(b []byte) []byte {
	b = quicvarint.Append(b, 0x4)
	var l int
	for id, val := range f.Other {
		l += quicvarint.Len(id) + quicvarint.Len(val)
	}
	if f.Datagram {
		l += quicvarint.Len(settingDatagram) + quicvarint.Len(1)
	}
	if f.ExtendedConnect {
		l += quicvarint.Len(settingExtendedConnect) + quicvarint.Len(1)
	}
	b = quicvarint.Append(b, uint64(l))
	if f.Datagram {
		b = quicvarint.Append(b, settingDatagram)
		b = quicvarint.Append(b, 1)
	}
	if f.ExtendedConnect {
		b = quicvarint.Append(b, settingExtendedConnect)
		b = quicvarint.Append(b, 1)
	}
	for id, val := range f.Other {
		b = quicvarint.Append(b, id)
		b = quicvarint.Append(b, val)
	}
	return b
}

type goAwayFrame struct {
	StreamID quic.StreamID
}

func parseGoAwayFrame(r io.ByteReader, l uint64) (*goAwayFrame, error) {
	frame := &goAwayFrame{}
	cbr := countingByteReader{ByteReader: r}
	id, err := quicvarint.Read(&cbr)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if uint64(cbr.Read) != l {
		return nil, errors.New("GOAWAY frame: inconsistent length")
	}
	frame.StreamID = quic.StreamID(id)
	return frame, nil
}

func (f *goAwayFrame) Append(b []byte) []byte {
	b = quicvarint.Append(b, 0x7)
	b = quicvarint.Append(b, uint64(quicvarint.Len(uint64(f.StreamID))))
	return quicvarint.Append(b, uint64(f.StreamID))
}
