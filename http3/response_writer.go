package http3

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/quic-go/qpack"
	"golang.org/x/net/http/httpguts"
)

// The HTTPStreamer allows taking over a HTTP/3 stream. The interface is implemented the http.Response.Body.
// On the client side, the stream will be closed for writing, unless the DontCloseRequestStream RoundTripOpt was set.
// When a stream is taken over, it's the caller's responsibility to close the stream.
type HTTPStreamer interface {
	HTTPStream() Stream
}

// The maximum length of an encoded HTTP/3 frame header is 16:
// The frame has a type and length field, both QUIC varints (maximum 8 bytes in length)
const frameHeaderLen = 16

const maxSmallResponseSize = 4096

const maxPooledHeaderBufCap = 64 << 10

type headerEncoderBuf struct {
	headerBuf bytes.Buffer
	enc       *qpack.Encoder
	outBuf    []byte
}

var headerEncoderBufPool = sync.Pool{
	New: func() any {
		b := &headerEncoderBuf{
			outBuf: make([]byte, 0, 256),
		}
		b.headerBuf.Grow(256)
		b.enc = qpack.NewEncoder(&b.headerBuf)
		return b
	},
}

func getHeaderEncoderBuf() *headerEncoderBuf {
	return headerEncoderBufPool.Get().(*headerEncoderBuf)
}

func putHeaderEncoderBuf(b *headerEncoderBuf) {
	_ = b.enc.Close()
	if b.headerBuf.Cap() > maxPooledHeaderBufCap || cap(b.outBuf) > maxPooledHeaderBufCap {
		return
	}
	b.headerBuf.Reset()
	b.outBuf = b.outBuf[:0]
	headerEncoderBufPool.Put(b)
}

type responseWriter struct {
	str *stream

	conn     Connection
	header   http.Header
	trailers map[string]struct{}
	buf      []byte
	status   int // status code passed to WriteHeader

	// for responses smaller than maxSmallResponseSize, we buffer calls to Write,
	// and automatically add the Content-Length header
	smallResponseBuf []byte
	scratch          *responseScratch

	contentLen     int64 // if handler set valid Content-Length header
	numWritten     int64 // bytes written
	headerComplete bool  // set once WriteHeader is called with a status code >= 200
	headerWritten  bool  // set once the response header has been serialized to the stream
	isHead         bool
	trailerWritten bool // set once the response trailers has been serialized to the stream
	writeBroken    bool // set after a partial frame write error to prevent corrupting HTTP/3 framing
	writeErr       error

	hijacked bool // set on HTTPStream is called

	logger *slog.Logger
}

var (
	_ http.ResponseWriter = &responseWriter{}
	_ http.Flusher        = &responseWriter{}
	_ Hijacker            = &responseWriter{}
	_ HTTPStreamer        = &responseWriter{}
)

const maxPooledResponseBufCap = 16 << 10

type responseScratch struct {
	buf              []byte
	smallResponseBuf []byte
}

var responseScratchPool = sync.Pool{
	New: func() any {
		return &responseScratch{}
	},
}

// acquireResponseWriter allocates a fresh responseWriter and http.Header per
// request (so retaining w.Header() after ServeHTTP returns never aliases a
// future request) while pooling internal non-escaping framing/buffering slices.
func acquireResponseWriter(str *stream, conn Connection, isHead bool, logger *slog.Logger) *responseWriter {
	sc := responseScratchPool.Get().(*responseScratch)
	return &responseWriter{
		str:              str,
		conn:             conn,
		header:           make(http.Header, 8),
		buf:              sc.buf[:0],
		smallResponseBuf: sc.smallResponseBuf[:0],
		scratch:          sc,
		contentLen:       -1,
		isHead:           isHead,
		logger:           logger,
	}
}

func releaseResponseWriter(w *responseWriter) {
	sc := w.scratch
	if sc == nil {
		return
	}
	w.scratch = nil
	if cap(w.smallResponseBuf) > maxSmallResponseSize {
		sc.smallResponseBuf = nil
	} else {
		sc.smallResponseBuf = w.smallResponseBuf[:0]
	}
	if cap(w.buf) > maxPooledResponseBufCap {
		sc.buf = nil
	} else {
		sc.buf = w.buf[:0]
	}
	w.smallResponseBuf = nil
	w.buf = nil
	responseScratchPool.Put(sc)
}

func newResponseWriter(str *stream, conn Connection, isHead bool, logger *slog.Logger) *responseWriter {
	return &responseWriter{
		str:        str,
		conn:       conn,
		header:     http.Header{},
		contentLen: -1,
		isHead:     isHead,
		logger:     logger,
	}
}

func (w *responseWriter) Header() http.Header {
	return w.header
}

func (w *responseWriter) WriteHeader(status int) {
	if w.headerComplete {
		return
	}

	// http status must be 3 digits
	if status < 100 || status > 999 {
		panic(fmt.Sprintf("invalid WriteHeader code %v", status))
	}
	w.status = status

	// immediately write 1xx headers
	if status < 200 {
		w.writeHeader(status)
		return
	}

	// We're done with headers once we write a status >= 200.
	w.headerComplete = true
	// Add Date header.
	// This is what the standard library does.
	// Can be disabled by setting the Date header to nil.
	if _, ok := w.header["Date"]; !ok {
		w.header.Set("Date", currentHTTPDate())
	}
	// Content-Length checking
	// use ParseUint instead of ParseInt, as negative values are invalid
	if clen := w.header.Get("Content-Length"); clen != "" {
		if cl, err := strconv.ParseUint(clen, 10, 63); err == nil {
			w.contentLen = int64(cl)
		} else {
			// emit a warning for malformed Content-Length and remove it
			logger := w.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Error("Malformed Content-Length", "value", clen)
			w.header.Del("Content-Length")
		}
	}
}

func (w *responseWriter) sniffContentType(p []byte) {
	// If no content type, apply sniffing algorithm to body.
	// We can't use `w.header.Get` here since if the Content-Type was set to nil, we shouldn't do sniffing.
	_, haveType := w.header["Content-Type"]

	// If the Content-Encoding was set and is non-blank, we shouldn't sniff the body.
	hasCE := w.header.Get("Content-Encoding") != ""
	if !hasCE && !haveType && len(p) > 0 {
		w.header.Set("Content-Type", http.DetectContentType(p))
	}
}

func (w *responseWriter) Write(p []byte) (int, error) {
	bodyAllowed := bodyAllowedForStatus(w.status)
	if !w.headerComplete {
		w.sniffContentType(p)
		w.WriteHeader(http.StatusOK)
		bodyAllowed = true
	}
	if !bodyAllowed {
		return 0, http.ErrBodyNotAllowed
	}

	if w.contentLen >= 0 && w.numWritten+int64(len(p)) > w.contentLen {
		return 0, http.ErrContentLength
	}

	if w.isHead {
		w.numWritten += int64(len(p))
		return len(p), nil
	}

	if w.writeBroken {
		return 0, w.writeErr
	}

	if !w.headerWritten {
		// Buffer small responses.
		// This allows us to automatically set the Content-Length field.
		if len(w.smallResponseBuf)+len(p) < maxSmallResponseSize {
			w.smallResponseBuf = append(w.smallResponseBuf, p...)
			w.numWritten += int64(len(p))
			return len(p), nil
		}
	}
	n, err := w.doWrite(p)
	w.numWritten += int64(n)
	return n, err
}

func (w *responseWriter) doWrite(p []byte) (int, error) {
	if w.writeBroken {
		return 0, w.writeErr
	}
	l := uint64(len(w.smallResponseBuf) + len(p))
	if !w.headerWritten {
		w.sniffContentType(w.smallResponseBuf)
		pb := getHeaderEncoderBuf()
		defer putHeaderEncoderBuf(pb)

		if err := w.encodeHeader(pb, w.status); err != nil {
			return 0, maybeReplaceError(err)
		}
		if l == 0 {
			written, err := w.str.writeUnframed(pb.outBuf)
			if err != nil {
				rerr := maybeReplaceError(err)
				if written > 0 {
					w.writeBroken = true
					w.writeErr = rerr
				}
				return 0, rerr
			}
			w.headerWritten = true
			return 0, nil
		}

		// Coalesce HEADERS + DATA frame header + smallResponseBuf (+ first chunk of p)
		// into a single writeUnframed call to avoid multiple lock acquisitions and
		// tiny header buffer allocations on the response hot path.
		hdrLen := len(pb.outBuf)
		pb.outBuf = (&dataFrame{Length: l}).Append(pb.outBuf)
		pb.outBuf = append(pb.outBuf, w.smallResponseBuf...)
		prefixLen := len(pb.outBuf)

		firstChunk := 0
		if len(p) > 0 {
			if space := max(protocol.MaxPacketBufferSize, maxSmallResponseSize) - prefixLen; space > 0 {
				firstChunk = min(len(p), space)
				pb.outBuf = append(pb.outBuf, p[:firstChunk]...)
			}
		}
		written, err := w.str.writeUnframed(pb.outBuf)
		if written >= hdrLen {
			w.headerWritten = true
		}
		if written >= prefixLen {
			w.smallResponseBuf = w.smallResponseBuf[:0]
		}
		if err != nil {
			rerr := maybeReplaceError(err)
			if written > 0 {
				w.writeBroken = true
				w.writeErr = rerr
			}
			writtenP := 0
			if written > prefixLen {
				writtenP = min(written-prefixLen, firstChunk)
			}
			return writtenP, rerr
		}
		if firstChunk < len(p) {
			n2, err := w.str.writeUnframed(p[firstChunk:])
			if err != nil {
				rerr := maybeReplaceError(err)
				w.writeBroken = true
				w.writeErr = rerr
				return firstChunk + n2, rerr
			}
			return firstChunk + n2, nil
		}
		return firstChunk, nil
	}

	if l == 0 {
		return 0, nil
	}
	df := &dataFrame{Length: l}
	w.buf = df.Append(w.buf[:0])
	hdrLen := len(w.buf)
	if len(w.smallResponseBuf) == 0 && len(p) > 0 {
		// Coalesce DATA frame header + first MTU chunk into reusable w.buf
		// (capped to MaxPacketBufferSize) instead of a local array that
		// escapes to the heap across the quic.Stream.Write interface call.
		chunk := min(len(p), protocol.MaxPacketBufferSize-hdrLen)
		w.buf = append(w.buf, p[:chunk]...)
		written, err := w.str.writeUnframed(w.buf)
		if err != nil {
			rerr := maybeReplaceError(err)
			if written > 0 {
				w.writeBroken = true
				w.writeErr = rerr
			}
			writtenP := 0
			if written > hdrLen {
				writtenP = min(written-hdrLen, chunk)
			}
			return writtenP, rerr
		}
		if chunk < len(p) {
			n2, err := w.str.writeUnframed(p[chunk:])
			if err != nil {
				rerr := maybeReplaceError(err)
				w.writeBroken = true
				w.writeErr = rerr
				return chunk + n2, rerr
			}
			return chunk + n2, nil
		}
		return chunk, nil
	}
	if written, err := w.str.writeUnframed(w.buf); err != nil {
		rerr := maybeReplaceError(err)
		if written > 0 {
			w.writeBroken = true
			w.writeErr = rerr
		}
		return 0, rerr
	}
	if len(w.smallResponseBuf) > 0 {
		if _, err := w.str.writeUnframed(w.smallResponseBuf); err != nil {
			rerr := maybeReplaceError(err)
			w.writeBroken = true
			w.writeErr = rerr
			return 0, rerr
		}
		w.smallResponseBuf = w.smallResponseBuf[:0]
	}
	var n int
	if len(p) > 0 {
		var err error
		n, err = w.str.writeUnframed(p)
		if err != nil {
			rerr := maybeReplaceError(err)
			w.writeBroken = true
			w.writeErr = rerr
			return n, rerr
		}
	}
	return n, nil
}

func (w *responseWriter) encodeHeader(pb *headerEncoderBuf, status int) error {
	if err := pb.enc.WriteField(qpack.HeaderField{Name: ":status", Value: formatStatusCode(status)}); err != nil {
		return err
	}

	// Handle trailer fields
	if vals, ok := w.header["Trailer"]; ok {
		for _, val := range vals {
			for _, trailer := range strings.Split(val, ",") {
				// We need to convert to the canonical header key value here because this will be called when using
				// headers.Add or headers.Set.
				trailer = textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(trailer))
				w.declareTrailer(trailer)
			}
		}
	}

	for k, v := range w.header {
		if _, excluded := w.trailers[k]; excluded {
			continue
		}
		// Ignore "Trailer:" prefixed headers
		if strings.HasPrefix(k, http.TrailerPrefix) {
			continue
		}
		lowerK := lowerHeaderName(k)
		// RFC 9114 §4.2: connection-specific headers and TE are forbidden in HTTP/3 responses.
		switch lowerK {
		case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te":
			continue
		}
		for index := range v {
			if err := pb.enc.WriteField(qpack.HeaderField{Name: lowerK, Value: v[index]}); err != nil {
				return err
			}
		}
	}

	buf := (&headersFrame{Length: uint64(pb.headerBuf.Len())}).Append(pb.outBuf[:0])
	buf = append(buf, pb.headerBuf.Bytes()...)
	pb.outBuf = buf
	return nil
}

func (w *responseWriter) writeHeader(status int) error {
	if w.writeBroken {
		return w.writeErr
	}
	pb := getHeaderEncoderBuf()
	defer putHeaderEncoderBuf(pb)

	if err := w.encodeHeader(pb, status); err != nil {
		return err
	}
	written, err := w.str.writeUnframed(pb.outBuf)
	if err != nil && written > 0 {
		w.writeBroken = true
		w.writeErr = maybeReplaceError(err)
	}
	return err
}

func (w *responseWriter) FlushError() error {
	if !w.headerComplete {
		w.WriteHeader(http.StatusOK)
	}
	_, err := w.doWrite(nil)
	return err
}

func (w *responseWriter) flushTrailers() {
	if w.trailerWritten {
		return
	}
	if err := w.writeTrailers(); err != nil {
		if w.logger != nil {
			w.logger.Debug("could not write trailers", "error", err)
		}
	}
}

func (w *responseWriter) Flush() {
	if err := w.FlushError(); err != nil {
		if w.logger != nil {
			w.logger.Debug("could not flush to stream", "error", err)
		}
	}
}

// declareTrailer adds a trailer to the trailer list, while also validating that the trailer has a
// valid name.
func (w *responseWriter) declareTrailer(k string) {
	name := strings.TrimPrefix(k, http.TrailerPrefix)
	if !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidTrailerHeader(name) {
		// Forbidden by RFC 9110, section 6.5.1.
		if w.logger != nil {
			w.logger.Debug("ignoring invalid trailer", slog.String("header", k))
		}
		return
	}
	if w.trailers == nil {
		w.trailers = make(map[string]struct{})
	}
	w.trailers[k] = struct{}{}
}

// hasNonEmptyTrailers checks to see if there are any trailers with an actual
// value set. This is possible by adding trailers to the "Trailers" header
// but never actually setting those names as trailers in the course of handling
// the request. In that case, this check may save us some allocations.
func (w *responseWriter) hasNonEmptyTrailers() bool {
	for trailer := range w.trailers {
		if vals := w.header[trailer]; len(vals) > 0 {
			return true
		}
	}
	return false
}

// writeTrailers will write trailers to the stream if there are any.
func (w *responseWriter) writeTrailers() error {
	if w.writeBroken {
		return w.writeErr
	}
	// promote headers added via "Trailer:" convention as trailers, these can be added after
	// streaming the status/headers have been written.
	for k := range w.header {
		// Handle "Trailer:" prefix
		if strings.HasPrefix(k, http.TrailerPrefix) {
			w.declareTrailer(k)
		}
	}

	if !w.hasNonEmptyTrailers() {
		return nil
	}

	pb := getHeaderEncoderBuf()
	defer putHeaderEncoderBuf(pb)

	for trailer := range w.trailers {
		trailerName := lowerHeaderName(strings.TrimPrefix(trailer, http.TrailerPrefix))
		// RFC 9114 §4.2: connection-specific headers and TE are forbidden in HTTP/3 trailers.
		switch trailerName {
		case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te":
			continue
		}
		if vals, ok := w.header[trailer]; ok {
			for _, val := range vals {
				if err := pb.enc.WriteField(qpack.HeaderField{Name: trailerName, Value: val}); err != nil {
					w.writeBroken = true
					w.writeErr = maybeReplaceError(err)
					return err
				}
			}
		}
	}

	if pb.headerBuf.Len() == 0 {
		return nil
	}
	buf := (&headersFrame{Length: uint64(pb.headerBuf.Len())}).Append(pb.outBuf[:0])
	buf = append(buf, pb.headerBuf.Bytes()...)
	pb.outBuf = buf
	_, err := w.str.writeUnframed(buf)
	if err != nil {
		w.writeBroken = true
		w.writeErr = maybeReplaceError(err)
		return err
	}
	w.trailerWritten = true
	return nil
}

func (w *responseWriter) HTTPStream() Stream {
	w.hijacked = true
	w.Flush()
	return w.str
}

func (w *responseWriter) wasStreamHijacked() bool { return w.hijacked }

func (w *responseWriter) Connection() Connection {
	return w.conn
}

func (w *responseWriter) SetReadDeadline(deadline time.Time) error {
	return w.str.SetReadDeadline(deadline)
}

func (w *responseWriter) SetWriteDeadline(deadline time.Time) error {
	return w.str.SetWriteDeadline(deadline)
}

// copied from http2/http2.go
// bodyAllowedForStatus reports whether a given response status code
// permits a body. See RFC 2616, section 4.4.
func bodyAllowedForStatus(status int) bool {
	switch {
	case status >= 100 && status <= 199:
		return false
	case status == http.StatusNoContent:
		return false
	case status == http.StatusNotModified:
		return false
	}
	return true
}
