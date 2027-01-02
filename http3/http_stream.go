package http3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/internal/protocol"

	"github.com/quic-go/qpack"
)

// A Stream is an HTTP/3 request stream.
// When writing to and reading from the stream, data is framed in HTTP/3 DATA frames.
type Stream interface {
	quic.Stream

	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

// A RequestStream is an HTTP/3 request stream.
// When writing to and reading from the stream, data is framed in HTTP/3 DATA frames.
type RequestStream interface {
	Stream

	// SendRequestHeader sends the HTTP request.
	// It is invalid to call it more than once.
	// It is invalid to call it after Write has been called.
	SendRequestHeader(req *http.Request) error

	// ReadResponse reads the HTTP response from the stream.
	// It is invalid to call it more than once.
	// It doesn't set Response.Request and Response.TLS.
	// It is invalid to call it after Read has been called.
	ReadResponse() (*http.Response, error)
}

type frameParseError struct{ err error }

func (e *frameParseError) Error() string { return "http3: parsing frame failed: " + e.err.Error() }
func (e *frameParseError) Unwrap() error { return e.err }

var dataFrameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, protocol.MaxPacketBufferSize)
		return &b
	},
}

type stream struct {
	quic.Stream
	conn *connection

	fp frameParser

	bytesRemainingInFrame uint64

	datagrams *datagrammer

	parseTrailer    func(io.Reader, uint64) error
	trailerRsp      *http.Response
	maxTrailerBytes uint64
	parsedTrailer   bool
	writeBroken     bool // set after a partial DATA frame write error to prevent corrupting HTTP/3 framing
	writeErr        error
}

var _ Stream = &stream{}

func newStream(str quic.Stream, conn *connection, datagrams *datagrammer, parseTrailer func(io.Reader, uint64) error) *stream {
	return &stream{
		Stream:       str,
		conn:         conn,
		fp:           frameParser{r: str, conn: conn},
		datagrams:    datagrams,
		parseTrailer: parseTrailer,
	}
}

func (s *stream) Read(b []byte) (int, error) {
	if s.bytesRemainingInFrame == 0 {
		if s.fp.r == nil {
			s.fp.r = s.Stream
			s.fp.conn = s.conn
		}
	parseLoop:
		for {
			frame, err := s.fp.ParseNext()
			if err != nil {
				return 0, err
			}
			switch f := frame.(type) {
			case *dataFrame:
				if s.parsedTrailer {
					if s.conn != nil {
						s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "DATA frame received after trailers")
					}
					return 0, errors.New("DATA frame received after trailers")
				}
				if f.Length == 0 {
					continue
				}
				s.bytesRemainingInFrame = f.Length
				break parseLoop
			case *headersFrame:
				if s.parsedTrailer {
					if s.conn != nil {
						s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "additional HEADERS frame received after trailers")
					}
					return 0, errors.New("additional HEADERS frame received after trailers")
				}
				s.parsedTrailer = true
				if s.conn.perspective == protocol.PerspectiveServer {
					if _, err := io.CopyN(io.Discard, s.Stream, int64(f.Length)); err != nil {
						if errors.Is(err, io.EOF) {
							return 0, io.ErrUnexpectedEOF
						}
						return 0, err
					}
					continue
				}
				if s.parseTrailer != nil {
					if err := s.parseTrailer(s.Stream, f.Length); err != nil {
						return 0, err
					}
				} else {
					hdr, err := s.conn.decodeTrailers(s.Stream, f.Length, s.maxTrailerBytes)
					if err != nil {
						return 0, err
					}
					if s.trailerRsp != nil {
						s.trailerRsp.Trailer = hdr
					}
				}
				continue
			default:
				s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
				// parseNextFrame skips over unknown frame types
				// Therefore, this condition is only entered when we parsed another known frame type.
				return 0, fmt.Errorf("peer sent an unexpected frame: %T", f)
			}
		}
	}

	var n int
	var err error
	if s.bytesRemainingInFrame < uint64(len(b)) {
		n, err = s.Stream.Read(b[:s.bytesRemainingInFrame])
	} else {
		n, err = s.Stream.Read(b)
	}
	s.bytesRemainingInFrame -= uint64(n)
	if errors.Is(err, io.EOF) && s.bytesRemainingInFrame > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (s *stream) hasMoreData() bool {
	return s.bytesRemainingInFrame > 0
}

func (s *stream) Write(b []byte) (int, error) {
	if s.writeBroken {
		return 0, s.writeErr
	}
	bp := dataFrameBufPool.Get().(*[]byte)
	buf := (*bp)[:0]
	buf = (&dataFrame{Length: uint64(len(b))}).Append(buf)
	hdrLen := len(buf)
	// Coalesce the DATA frame header with the first MTU-sized chunk to avoid
	// sending a standalone tiny header write (extra StreamFrame, lock, wake).
	first := min(len(b), protocol.MaxPacketBufferSize-hdrLen)
	buf = append(buf, b[:first]...)
	n, err := s.Stream.Write(buf)
	// Return the pooled buffer before any second (potentially blocking) write.
	dataFrameBufPool.Put(bp)
	written := max(0, n-hdrLen)
	if err != nil {
		if n > 0 {
			s.writeBroken = true
			s.writeErr = err
		}
		return written, err
	}
	if first < len(b) {
		n2, err := s.Stream.Write(b[first:])
		if err != nil {
			s.writeBroken = true
			s.writeErr = err
		}
		return written + n2, err
	}
	return written, nil
}

func (s *stream) writeUnframed(b []byte) (int, error) {
	return s.Stream.Write(b)
}

func (s *stream) StreamID() protocol.StreamID {
	return s.Stream.StreamID()
}

// The stream conforms to the quic.Stream interface, but instead of writing to and reading directly
// from the QUIC stream, it writes to and reads from the HTTP stream.
type requestStream struct {
	stream

	respBody     hijackableBody
	responseBody io.ReadCloser // set by ReadResponse
	cancelWG     sync.WaitGroup

	decoder            *qpack.Decoder
	requestWriter      *requestWriter
	maxHeaderBytes     uint64
	stopCancel         func() bool
	useCount           *atomic.Int64
	disableCompression bool
	response           *http.Response
	trace              *httptrace.ClientTrace

	sentRequest   bool
	requestedGzip bool
	isConnect     bool
	isHead        bool
	firstByte     bool
}

type fullRequestStream struct {
	rs             requestStream
	inlineResponse http.Response
}

type datagramRequestStream struct {
	rs             requestStream
	inlineResponse http.Response
	inlineState    stateTrackingStream
	inlineDatagram datagrammer
}

var _ RequestStream = &requestStream{}

func newRequestStream(
	str *stream,
	requestWriter *requestWriter,
	decoder *qpack.Decoder,
	disableCompression bool,
	maxHeaderBytes uint64,
	rsp *http.Response,
	trace *httptrace.ClientTrace,
) *requestStream {
	return &requestStream{
		stream:             *str,
		requestWriter:      requestWriter,
		decoder:            decoder,
		disableCompression: disableCompression,
		maxHeaderBytes:     maxHeaderBytes,
		response:           rsp,
		trace:              trace,
	}
}

func (s *requestStream) Read(b []byte) (int, error) {
	if s.responseBody == nil {
		return 0, errors.New("http3: invalid use of RequestStream.Read: need to call ReadResponse first")
	}
	return s.responseBody.Read(b)
}

func (s *requestStream) SendRequestHeader(req *http.Request) error {
	if s.sentRequest {
		return errors.New("http3: invalid duplicate use of SendRequestHeader")
	}
	if !s.disableCompression && req.Method != http.MethodHead &&
		req.Header.Get("Accept-Encoding") == "" && req.Header.Get("Range") == "" {
		s.requestedGzip = true
	}
	s.isConnect = req.Method == http.MethodConnect
	s.isHead = req.Method == http.MethodHead
	s.sentRequest = true
	return s.requestWriter.WriteRequestHeader(s.Stream, req, s.requestedGzip)
}

// SendConnectRequest sends a plain HTTP/3 CONNECT request header without
// requiring the caller to allocate an *http.Request or *url.URL.
func (s *requestStream) SendConnectRequest(authority string, header http.Header) error {
	if s.sentRequest {
		return errors.New("http3: invalid duplicate use of SendRequestHeader")
	}
	s.isConnect = true
	s.sentRequest = true
	return s.requestWriter.WriteConnectRequestHeader(s.Stream, authority, header)
}

func (s *requestStream) readResponseHeaderBlock() ([]byte, bool, error) {
	var fp *frameParser
	if s.trace != nil && s.trace.GotFirstResponseByte != nil {
		fp = &frameParser{
			conn: s.conn,
			r: &tracingReader{
				Reader: s.Stream,
				first:  &s.firstByte,
				trace:  s.trace,
			},
		}
	} else {
		if s.fp.r == nil {
			s.fp.r = s.Stream
			s.fp.conn = s.conn
		}
		fp = &s.fp
	}
	frame, err := fp.ParseNext()
	if err != nil {
		s.Stream.CancelRead(quic.StreamErrorCode(ErrCodeFrameError))
		s.Stream.CancelWrite(quic.StreamErrorCode(ErrCodeFrameError))
		return nil, false, &frameParseError{err: err}
	}
	hf, ok := frame.(*headersFrame)
	if !ok {
		s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "expected first frame to be a HEADERS frame")
		return nil, false, errors.New("http3: expected first frame to be a HEADERS frame")
	}
	if hf.Length > s.maxHeaderBytes {
		s.Stream.CancelRead(quic.StreamErrorCode(ErrCodeFrameError))
		s.Stream.CancelWrite(quic.StreamErrorCode(ErrCodeFrameError))
		return nil, false, fmt.Errorf("http3: HEADERS frame too large: %d bytes (max: %d)", hf.Length, s.maxHeaderBytes)
	}
	headerBlock, pooled := getQPACKDecodeBuf(hf.Length)
	if _, err := io.ReadFull(s.Stream, headerBlock); err != nil {
		putQPACKDecodeBuf(headerBlock, pooled)
		s.Stream.CancelRead(quic.StreamErrorCode(ErrCodeRequestIncomplete))
		s.Stream.CancelWrite(quic.StreamErrorCode(ErrCodeRequestIncomplete))
		return nil, false, fmt.Errorf("http3: failed to read response headers: %w", err)
	}
	return headerBlock, pooled, nil
}

func (s *requestStream) handleHeaderParseError(err error) error {
	var qpackErr *qpackError
	if errors.As(err, &qpackErr) {
		// RFC 9204 §§2.2.3, 3.1, 4.5.1: invalid static index, illegal
		// Required Insert Count, and invalid dynamic refs are connection
		// errors of QPACK_DECOMPRESSION_FAILED. §7.4 allows a stream
		// error only for values too large to decode. QPACK state is
		// connection-scoped: after a decode failure every later stream
		// on this connection would mis-decode, so closing the stream is
		// not enough.
		s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeQPACKDecompressionFailed), err.Error())
		return fmt.Errorf("http3: invalid response: %w", err)
	}
	errCode := ErrCodeMessageError
	if errors.Is(err, errHeaderTooLarge) {
		errCode = ErrCodeExcessiveLoad
	}
	s.Stream.CancelRead(quic.StreamErrorCode(errCode))
	s.Stream.CancelWrite(quic.StreamErrorCode(errCode))
	return fmt.Errorf("http3: invalid response: %w", err)
}

func (s *requestStream) ReadResponse() (*http.Response, error) {
	headerBlock, pooled, err := s.readResponseHeaderBlock()
	if err != nil {
		return nil, err
	}
	defer putQPACKDecodeBuf(headerBlock, pooled)
	if s.response == nil {
		s.response = &http.Response{}
		s.trailerRsp = s.response
	}
	res := s.response
	// Reset response fields that might have been set by a preceding 1xx informational response.
	res.Trailer = nil
	res.Uncompressed = false
	err = updateResponseFromHeadersIncremental(res, s.decoder.Decode(headerBlock), int(s.maxHeaderBytes))
	if err != nil {
		return nil, s.handleHeaderParseError(err)
	}

	// Check that the server doesn't send more data in DATA frames than indicated by the Content-Length header (if set).
	// See section 4.1.2 of RFC 9114.
	// Successful 2xx CONNECT responses open an unbounded tunnel stream (RFC 9110 §9.3.6).
	// HEAD and bodyless status codes (1xx, 204, 304) carry no body even when Content-Length > 0.
	isSuccessfulConnect := s.isConnect && res.StatusCode >= 200 && res.StatusCode < 300
	bodyContentLength := res.ContentLength
	if isSuccessfulConnect {
		bodyContentLength = -1
	} else if s.isHead || !bodyAllowedForStatus(res.StatusCode) {
		bodyContentLength = 0
	}
	s.respBody = hijackableBody{
		body:       makeBody(&s.stream, bodyContentLength),
		stopCancel: s.stopCancel,
		useCount:   s.useCount,
	}
	respBody := &s.respBody

	// Rules for when to set Content-Length are defined in https://tools.ietf.org/html/rfc7230#section-3.3.2.
	isInformational := res.StatusCode >= 100 && res.StatusCode < 200
	isNoContent := res.StatusCode == http.StatusNoContent
	if (isInformational || isNoContent || isSuccessfulConnect) && res.ContentLength == -1 {
		res.ContentLength = 0
	}
	if s.requestedGzip && !s.isHead && !isSuccessfulConnect && bodyAllowedForStatus(res.StatusCode) && res.ContentLength != 0 && strings.EqualFold(res.Header.Get("Content-Encoding"), "gzip") {
		res.Header.Del("Content-Encoding")
		res.Header.Del("Content-Length")
		res.ContentLength = -1
		s.responseBody = newGzipReader(respBody)
		res.Uncompressed = true
	} else {
		s.responseBody = respBody
	}
	res.Body = s.responseBody
	return res, nil
}

// ReadConnectStatus reads and validates an HTTP/3 response header block for a
// CONNECT tunnel without allocating an http.Header map or value slab.
// Non-terminal 1xx informational responses are skipped (up to max1xxResponses).
func (s *requestStream) ReadConnectStatus() (int, string, error) {
	const max1xxResponses = 5
	num1xx := 0
	var (
		statusCode    int
		statusStr     string
		contentLength int64
	)
	for {
		headerBlock, pooled, err := s.readResponseHeaderBlock()
		if err != nil {
			return 0, "", err
		}
		hdr, err := parseHeadersIncrementalMode(s.decoder.Decode(headerBlock), false, true, int(s.maxHeaderBytes))
		if err != nil {
			putQPACKDecodeBuf(headerBlock, pooled)
			return 0, "", s.handleHeaderParseError(err)
		}
		if hdr.Status == "" {
			putQPACKDecodeBuf(headerBlock, pooled)
			return 0, "", s.handleHeaderParseError(errors.New("missing status field"))
		}
		statusCode, statusStr, err = parseStatusCode(hdr.Status)
		putQPACKDecodeBuf(headerBlock, pooled)
		if err != nil {
			return 0, "", s.handleHeaderParseError(err)
		}
		contentLength = hdr.ContentLength
		if statusCode >= 100 && statusCode <= 199 && statusCode != http.StatusSwitchingProtocols {
			num1xx++
			if num1xx > max1xxResponses {
				s.Stream.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
				s.Stream.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
				return 0, "", errors.New("http: too many 1xx informational responses")
			}
			continue
		}
		break
	}
	isSuccessfulConnect := s.isConnect && statusCode >= 200 && statusCode < 300
	bodyContentLength := contentLength
	if isSuccessfulConnect {
		bodyContentLength = -1
	} else if s.isHead || !bodyAllowedForStatus(statusCode) {
		bodyContentLength = 0
	}
	s.respBody = hijackableBody{
		body:       makeBody(&s.stream, bodyContentLength),
		stopCancel: s.stopCancel,
		useCount:   s.useCount,
	}
	s.responseBody = &s.respBody
	return statusCode, statusStr, nil
}

func (s *stream) SendDatagram(b []byte) error {
	if s.datagrams == nil {
		return errors.New("http3: datagram support disabled")
	}
	// TODO: reject if datagrams are not negotiated (yet)
	return s.datagrams.Send(b)
}

// SendDatagramWithContextID sends an HTTP/3 datagram prefixed with contextID
// without requiring the caller to allocate or copy into a temporary buffer.
func (s *stream) SendDatagramWithContextID(contextID byte, b []byte) error {
	if s.datagrams == nil {
		return errors.New("http3: datagram support disabled")
	}
	return s.datagrams.SendWithContextID(contextID, b)
}

// ReleaseDatagram returns a datagram buffer handed out by ReceiveDatagram to
// the connection's receive pool. Callers that are done with the payload (for
// example after copying it out) must release it exactly once; a buffer that is
// never released is still garbage-collected, but forfeits the pool's
// allocation savings on the datagram path.
func (s *stream) ReleaseDatagram(data []byte) {
	s.conn.ReleaseDatagram(data)
}

func (s *stream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if s.datagrams == nil {
		return nil, errors.New("http3: datagram support disabled")
	}
	// TODO: reject if datagrams are not negotiated (yet)
	return s.datagrams.Receive(ctx)
}

type tracingReader struct {
	io.Reader
	first *bool
	trace *httptrace.ClientTrace
}

func (r *tracingReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if n > 0 && r.first != nil && !*r.first {
		traceGotFirstResponseByte(r.trace)
		*r.first = true
	}
	return n, err
}
