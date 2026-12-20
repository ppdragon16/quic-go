package quicvarint

import (
	"bytes"
	"io"
)

// Reader implements both the io.ByteReader and io.Reader interfaces.
type Reader interface {
	io.ByteReader
	io.Reader
}

var _ Reader = &bytes.Reader{}

type byteReader struct {
	io.Reader
	buf [1]byte
}

var _ Reader = &byteReader{}

// NewReader returns a Reader for r.
// If r already implements both io.ByteReader and io.Reader, NewReader returns r.
// Otherwise, r is wrapped to add the missing interfaces.
func NewReader(r io.Reader) Reader {
	if r, ok := r.(Reader); ok {
		return r
	}
	return &byteReader{Reader: r}
}

func (r *byteReader) ReadByte() (byte, error) {
	// Per io.Reader contract, (0, nil) means "nothing happened" and must not
	// be treated as EOF or return a stale byte from a previous ReadByte call.
	for range 100 {
		n, err := r.Reader.Read(r.buf[:])
		if n == 1 {
			if err == io.EOF {
				err = nil
			}
			return r.buf[0], err
		}
		if err != nil {
			return 0, err
		}
	}
	return 0, io.ErrNoProgress
}

// Writer implements both the io.ByteWriter and io.Writer interfaces.
type Writer interface {
	io.ByteWriter
	io.Writer
}

var _ Writer = &bytes.Buffer{}

type byteWriter struct {
	io.Writer
	buf [1]byte
}

var _ Writer = &byteWriter{}

// NewWriter returns a Writer for w.
// If r already implements both io.ByteWriter and io.Writer, NewWriter returns w.
// Otherwise, w is wrapped to add the missing interfaces.
func NewWriter(w io.Writer) Writer {
	if w, ok := w.(Writer); ok {
		return w
	}
	return &byteWriter{Writer: w}
}

func (w *byteWriter) WriteByte(c byte) error {
	w.buf[0] = c
	n, err := w.Writer.Write(w.buf[:])
	if err == nil && n == 0 {
		return io.ErrShortWrite
	}
	return err
}
