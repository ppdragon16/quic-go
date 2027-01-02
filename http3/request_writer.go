package http3

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"

	"github.com/daeuniverse/quic-go"
	"github.com/quic-go/qpack"
)

const bodyCopyBufferSize = 8 * 1024

type requestWriter struct{}

func newRequestWriter() *requestWriter {
	return &requestWriter{}
}

func (w *requestWriter) WriteRequestHeader(str quic.Stream, req *http.Request, gzip bool) error {
	// TODO: figure out how to add support for trailers
	pb := getHeaderEncoderBuf()
	defer putHeaderEncoderBuf(pb)

	if err := w.encodeHeaders(pb.enc, req, gzip, "", actualContentLength(req)); err != nil {
		return err
	}

	buf := (&headersFrame{Length: uint64(pb.headerBuf.Len())}).Append(pb.outBuf[:0])
	buf = append(buf, pb.headerBuf.Bytes()...)
	pb.outBuf = buf
	if _, err := str.Write(buf); err != nil {
		return err
	}
	trace := httptrace.ContextClientTrace(req.Context())
	traceWroteHeaders(trace)
	return nil
}

// WriteConnectRequestHeader encodes and writes a plain HTTP/3 CONNECT request
// header without requiring the caller to allocate an *http.Request or *url.URL.
func (w *requestWriter) WriteConnectRequestHeader(str quic.Stream, authority string, header http.Header) error {
	host, err := httpguts.PunycodeHostPort(authority)
	if err != nil {
		return err
	}
	if host == "" || !httpguts.ValidHostHeader(host) {
		return errors.New("http3: invalid Host header")
	}

	pb := getHeaderEncoderBuf()
	defer putHeaderEncoderBuf(pb)

	pb.enc.WriteField(qpack.HeaderField{Name: ":authority", Value: host})
	pb.enc.WriteField(qpack.HeaderField{Name: ":method", Value: http.MethodConnect})
	if err := encodeHeaderFields(pb.enc, http.MethodConnect, header, false, 0, nil, false); err != nil {
		return err
	}

	buf := (&headersFrame{Length: uint64(pb.headerBuf.Len())}).Append(pb.outBuf[:0])
	buf = append(buf, pb.headerBuf.Bytes()...)
	pb.outBuf = buf
	_, err = str.Write(buf)
	return err
}

func isExtendedConnectRequest(req *http.Request) bool {
	return req.Method == http.MethodConnect && req.Proto != "" && req.Proto != "HTTP/1.1"
}

// copied from net/transport.go
// Modified to support Extended CONNECT:
// Contrary to what the godoc for the http.Request says,
// we do respect the Proto field if the method is CONNECT.
func (w *requestWriter) encodeHeaders(enc *qpack.Encoder, req *http.Request, addGzipHeader bool, trailers string, contentLength int64) error {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	host, err := httpguts.PunycodeHostPort(host)
	if err != nil {
		return err
	}
	if !httpguts.ValidHostHeader(host) {
		return errors.New("http3: invalid Host header")
	}

	// http.NewRequest sets this field to HTTP/1.1
	isExtendedConnect := isExtendedConnectRequest(req)

	var path string
	if req.Method != http.MethodConnect || isExtendedConnect {
		path = req.URL.RequestURI()
		if !validPseudoPath(path) {
			orig := path
			path = strings.TrimPrefix(path, req.URL.Scheme+"://"+host)
			if !validPseudoPath(path) {
				if req.URL.Opaque != "" {
					return fmt.Errorf("invalid request :path %q from URL.Opaque = %q", orig, req.URL.Opaque)
				} else {
					return fmt.Errorf("invalid request :path %q", orig)
				}
			}
		}
	}

	method := req.Method
	if method == "" {
		method = http.MethodGet
	}

	trace := httptrace.ContextClientTrace(req.Context())
	traceHeaders := traceHasWroteHeaderField(trace)
	if traceHeaders {
		// Validate before emitting any WroteHeaderField trace callbacks so
		// invalid requests never report partially written headers.
		for k, vv := range req.Header {
			if !httpguts.ValidHeaderFieldName(k) {
				return fmt.Errorf("invalid HTTP header name %q", k)
			}
			for _, v := range vv {
				if !httpguts.ValidHeaderFieldValue(v) {
					return fmt.Errorf("invalid HTTP header value %q for header %q", v, k)
				}
			}
		}
	}
	writeField := func(name, value string) {
		enc.WriteField(qpack.HeaderField{Name: name, Value: value})
		if traceHeaders {
			traceWroteHeaderField(trace, name, value)
		}
	}

	// 8.1.2.3 Request Pseudo-Header Fields
	// The :path pseudo-header field includes the path and query parts of the
	// target URI (the path-absolute production and optionally a '?' character
	// followed by the query production (see Sections 3.3 and 3.4 of [RFC3986]).
	writeField(":authority", host)
	writeField(":method", method)
	if method != http.MethodConnect || isExtendedConnect {
		writeField(":path", path)
		writeField(":scheme", req.URL.Scheme)
	}
	if isExtendedConnect {
		writeField(":protocol", req.Proto)
	}
	if trailers != "" {
		writeField("trailer", trailers)
	}

	return encodeHeaderFields(enc, method, req.Header, addGzipHeader, contentLength, trace, traceHeaders)
}

func encodeHeaderFields(enc *qpack.Encoder, method string, header http.Header, addGzipHeader bool, contentLength int64, trace *httptrace.ClientTrace, traceHeaders bool) error {
	writeField := func(name, value string) {
		enc.WriteField(qpack.HeaderField{Name: name, Value: value})
		if traceHeaders {
			traceWroteHeaderField(trace, name, value)
		}
	}

	// Validate and encode headers in a single pass. enc writes into a pooled
	// static-only QPACK buffer discarded on error, so returning early never
	// pollutes shared encoder state.
	var didUA bool
	for k, vv := range header {
		if !httpguts.ValidHeaderFieldName(k) {
			return fmt.Errorf("invalid HTTP header name %q", k)
		}
		for _, v := range vv {
			if !httpguts.ValidHeaderFieldValue(v) {
				return fmt.Errorf("invalid HTTP header value %q for header %q", v, k)
			}
		}
		lowerK := lowerHeaderName(k)
		switch lowerK {
		case "host", "content-length":
			// Host is :authority, already sent.
			// Content-Length is automatic, set below.
			continue
		case "connection", "proxy-connection", "transfer-encoding", "upgrade", "keep-alive":
			// Per 8.1.2.2 Connection-Specific Header Fields, don't send
			// connection-specific fields.
			continue
		case "user-agent":
			// Match Go's http1 behavior: at most one User-Agent.
			// If set to nil or empty string, omit it; otherwise include default below.
			didUA = true
			if len(vv) < 1 {
				continue
			}
			vv = vv[:1]
			if vv[0] == "" {
				continue
			}
		}
		for _, v := range vv {
			writeField(lowerK, v)
		}
	}
	if shouldSendReqContentLength(method, contentLength) {
		writeField("content-length", strconv.FormatInt(contentLength, 10))
	}
	if addGzipHeader {
		writeField("accept-encoding", "gzip")
	}
	if !didUA {
		writeField("user-agent", defaultUserAgent)
	}

	return nil
}

// authorityAddr returns a given authority (a host/IP, or host:port / ip:port)
// and returns a host:port. The port 443 is added if needed.
func authorityAddr(authority string) (addr string) {
	// Fast path for lowercase ASCII host/IPv4 with optional numeric :port
	// (the common DoH3 / MASQUE case). Avoids net.SplitHostPort's *net.AddrError
	// allocation on missing port, idna.ToASCII, and net.JoinHostPort.
	if len(authority) > 0 {
		colon := -1
		asciiFast := true
		for i := 0; i < len(authority); i++ {
			c := authority[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
				continue
			}
			if c == ':' && colon == -1 && i > 0 && i+1 < len(authority) {
				colon = i
				for j := i + 1; j < len(authority); j++ {
					if authority[j] < '0' || authority[j] > '9' {
						asciiFast = false
						break
					}
				}
				break
			}
			asciiFast = false
			break
		}
		if asciiFast {
			if colon >= 0 {
				return authority
			}
			return authority + ":443"
		}
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil { // authority didn't have a port
		port = "443"
		host = authority
	}
	if a, err := idna.ToASCII(host); err == nil {
		host = a
	}
	// IPv6 address literal, without a port:
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host + ":" + port
	}
	return net.JoinHostPort(host, port)
}

// validPseudoPath reports whether v is a valid :path pseudo-header
// value. It must be either:
//
//	*) a non-empty string starting with '/'
//	*) the string '*', for OPTIONS requests.
//
// For now this is only used a quick check for deciding when to clean
// up Opaque URLs before sending requests from the Transport.
// See golang.org/issue/16847
//
// We used to enforce that the path also didn't start with "//", but
// Google's GFE accepts such paths and Chrome sends them, so ignore
// that part of the spec. See golang.org/issue/19103.
func validPseudoPath(v string) bool {
	return (len(v) > 0 && v[0] == '/') || v == "*"
}

// actualContentLength returns a sanitized version of
// req.ContentLength, where 0 actually means zero (not unknown) and -1
// means unknown.
func actualContentLength(req *http.Request) int64 {
	if req.Body == nil {
		return 0
	}
	if req.ContentLength != 0 {
		return req.ContentLength
	}
	return -1
}

// shouldSendReqContentLength reports whether the http2.Transport should send
// a "content-length" request header. This logic is basically a copy of the net/http
// transferWriter.shouldSendContentLength.
// The contentLength is the corrected contentLength (so 0 means actually 0, not unknown).
// -1 means unknown.
func shouldSendReqContentLength(method string, contentLength int64) bool {
	if contentLength > 0 {
		return true
	}
	if contentLength < 0 {
		return false
	}
	// For zero bodies, whether we send a content-length depends on the method.
	// It also kinda doesn't matter for http2 either way, with END_STREAM.
	switch method {
	case "POST", "PUT", "PATCH":
		return true
	default:
		return false
	}
}
