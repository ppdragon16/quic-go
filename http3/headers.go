package http3

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/http/httpguts"

	quicpool "github.com/daeuniverse/quic-go/pool"
	"github.com/quic-go/qpack"
)

const maxPooledDecodeBufSize = 64 << 10

type cachedDateValue struct {
	sec int64
	str string
}

var (
	cachedDate        atomic.Pointer[cachedDateValue]
	statusCodeStrings [500]string
	statusLineStrings [500]string
	commonLowerHeader = map[string]string{
		"Accept":                      "accept",
		"Accept-Charset":              "accept-charset",
		"Accept-Encoding":             "accept-encoding",
		"Accept-Language":             "accept-language",
		"Accept-Ranges":               "accept-ranges",
		"Access-Control-Allow-Origin": "access-control-allow-origin",
		"Age":                         "age",
		"Allow":                       "allow",
		"Alt-Svc":                     "alt-svc",
		"Authorization":               "authorization",
		"Cache-Control":               "cache-control",
		"Capsule-Protocol":            "capsule-protocol",
		"Content-Disposition":         "content-disposition",
		"Content-Encoding":            "content-encoding",
		"Content-Language":            "content-language",
		"Content-Length":              "content-length",
		"Content-Location":            "content-location",
		"Content-Range":               "content-range",
		"Content-Type":                "content-type",
		"Cookie":                      "cookie",
		"Date":                        "date",
		"Etag":                        "etag",
		"Expect":                      "expect",
		"Expires":                     "expires",
		"From":                        "from",
		"Grpc-Encoding":               "grpc-encoding",
		"Grpc-Message":                "grpc-message",
		"Grpc-Status":                 "grpc-status",
		"Grpc-Timeout":                "grpc-timeout",
		"Host":                        "host",
		"If-Match":                    "if-match",
		"If-Modified-Since":           "if-modified-since",
		"If-None-Match":               "if-none-match",
		"If-Range":                    "if-range",
		"If-Unmodified-Since":         "if-unmodified-since",
		"Last-Modified":               "last-modified",
		"Link":                        "link",
		"Location":                    "location",
		"Max-Forwards":                "max-forwards",
		"Origin":                      "origin",
		"Pragma":                      "pragma",
		"Proxy-Authenticate":          "proxy-authenticate",
		"Proxy-Authorization":         "proxy-authorization",
		"Range":                       "range",
		"Referer":                     "referer",
		"Refresh":                     "refresh",
		"Retry-After":                 "retry-after",
		"Server":                      "server",
		"Set-Cookie":                  "set-cookie",
		"Strict-Transport-Security":   "strict-transport-security",
		"Te":                          "te",
		"Trailer":                     "trailer",
		"User-Agent":                  "user-agent",
		"Vary":                        "vary",
		"Via":                         "via",
		"Www-Authenticate":            "www-authenticate",
		"X-Content-Type-Options":      "x-content-type-options",
		"X-Forwarded-For":             "x-forwarded-for",
		"X-Forwarded-Host":            "x-forwarded-host",
		"X-Forwarded-Proto":           "x-forwarded-proto",
		"X-Frame-Options":             "x-frame-options",
		"X-Request-Id":                "x-request-id",
	}
	commonCanonicalHeader map[string]string
)

func init() {
	for i := range statusCodeStrings {
		code := 100 + i
		s := strconv.Itoa(code)
		statusCodeStrings[i] = s
		statusLineStrings[i] = s + " " + http.StatusText(code)
	}
	commonCanonicalHeader = make(map[string]string, len(commonLowerHeader))
	for canon, lower := range commonLowerHeader {
		commonCanonicalHeader[lower] = canon
	}
}

func isLowerHeaderName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			return false
		}
		if c >= 0x80 {
			return strings.ToLower(s) == s
		}
	}
	return true
}

func formatStatusCode(status int) string {
	if status >= 100 && status < 600 {
		return statusCodeStrings[status-100]
	}
	return strconv.Itoa(status)
}

func currentHTTPDate() string {
	now := time.Now()
	sec := now.Unix()
	if cur := cachedDate.Load(); cur != nil && cur.sec == sec {
		return cur.str
	}
	s := now.UTC().Format(http.TimeFormat)
	cachedDate.Store(&cachedDateValue{sec: sec, str: s})
	return s
}

func lowerHeaderName(k string) string {
	if lower, ok := commonLowerHeader[k]; ok {
		return lower
	}
	// Avoid allocating if k is already lowercase ASCII (e.g. pseudo-headers or pre-lowercased keys).
	for i := 0; i < len(k); i++ {
		if (k[i] >= 'A' && k[i] <= 'Z') || k[i] >= 0x80 {
			return strings.ToLower(k)
		}
	}
	return k
}

func getQPACKDecodeBuf(l uint64) ([]byte, bool) {
	if l == 0 {
		return nil, false
	}
	if l <= maxPooledDecodeBufSize {
		return quicpool.GetBuffer(int(l)), true
	}
	return make([]byte, l), false
}

func putQPACKDecodeBuf(b []byte, pooled bool) {
	if pooled {
		quicpool.PutBuffer(b)
	}
}

// decodeFull decodes a complete QPACK header block into a slice of header
// fields. It mirrors the removed qpack.Decoder.DecodeFull API and is kept for
// the writer/serializer tests, which feed pre-encoded blocks back through a
// decoder.
func decodeFull(decoder *qpack.Decoder, p []byte) ([]qpack.HeaderField, error) {
	if len(p) == 0 {
		return []qpack.HeaderField{}, nil
	}
	dec := decoder.Decode(p)
	var hfs []qpack.HeaderField
	for {
		hf, err := dec()
		if errors.Is(err, io.EOF) {
			return hfs, nil
		}
		if err != nil {
			return nil, err
		}
		hfs = append(hfs, hf)
	}
}

type header struct {
	// Pseudo header fields defined in RFC 9114
	Path      string
	Method    string
	Authority string
	Scheme    string
	Status    string
	// for Extended connect
	Protocol string
	// parsed and deduplicated. -1 if no Content-Length header is sent
	ContentLength int64
	// all non-pseudo headers
	Headers http.Header
}

// connection-specific header fields must not be sent on HTTP/3
var invalidHeaderFields = [...]string{
	"connection",
	"keep-alive",
	"proxy-connection",
	"transfer-encoding",
	"upgrade",
}

type qpackError struct{ err error }

func (e *qpackError) Error() string { return fmt.Sprintf("qpack: %v", e.err) }
func (e *qpackError) Unwrap() error { return e.err }

var errHeaderTooLarge = errors.New("http3: headers too large")

func decodeFromSlice(headers []qpack.HeaderField) qpack.DecodeFunc {
	var i int
	return func() (qpack.HeaderField, error) {
		if i >= len(headers) {
			return qpack.HeaderField{}, io.EOF
		}
		h := headers[i]
		i++
		return h, nil
	}
}

func parseHeaders(headers []qpack.HeaderField, isRequest bool) (header, error) {
	return parseHeadersIncremental(decodeFromSlice(headers), isRequest, math.MaxInt)
}

func parseHeadersIncremental(decode qpack.DecodeFunc, isRequest bool, sizeLimit int) (header, error) {
	return parseHeadersIncrementalMode(decode, isRequest, false, sizeLimit)
}

func parseHeadersIncrementalMode(decode qpack.DecodeFunc, isRequest, discardHeaders bool, sizeLimit int) (header, error) {
	var hdr header
	if !discardHeaders {
		hdr.Headers = make(http.Header)
	}
	var readFirstRegularHeader, readContentLength bool
	var seenPseudo uint8
	var contentLengthStr string
	var valSlab []string
	slabCap := 4
	addHeader := func(canon, val string) {
		if discardHeaders {
			return
		}
		if existing, ok := hdr.Headers[canon]; ok {
			hdr.Headers[canon] = append(existing, val)
			return
		}
		if len(valSlab) == 0 {
			valSlab = make([]string, slabCap)
			slabCap = 8
		}
		valSlab[0] = val
		hdr.Headers[canon] = valSlab[:1:1]
		valSlab = valSlab[1:]
	}
	for {
		h, err := decode()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return header{}, &qpackError{err: err}
		}
		sizeLimit -= len(h.Name) + len(h.Value) + 32
		if sizeLimit < 0 {
			return header{}, errHeaderTooLarge
		}
		// Fast path: all keys in commonCanonicalHeader are valid lowercase non-pseudo
		// HTTP header names and are never connection-specific invalid headers.
		if canon, isCommon := commonCanonicalHeader[h.Name]; isCommon {
			if !httpguts.ValidHeaderFieldValue(h.Value) {
				return header{}, fmt.Errorf("invalid header field value for %s: %q", h.Name, h.Value)
			}
			if h.Name == "te" && (!isRequest || h.Value != "trailers") {
				return header{}, fmt.Errorf("invalid TE header field value: %q", h.Value)
			}
			readFirstRegularHeader = true
			if h.Name == "content-length" {
				// Ignore duplicate Content-Length headers.
				// Fail if the duplicates differ.
				if !readContentLength {
					readContentLength = true
					contentLengthStr = h.Value
				} else if contentLengthStr != h.Value {
					return header{}, fmt.Errorf("contradicting content lengths (%s and %s)", contentLengthStr, h.Value)
				}
			} else {
				addHeader(canon, h.Value)
			}
			continue
		}
		// field names need to be lowercase, see section 4.2 of RFC 9114
		if !isLowerHeaderName(h.Name) {
			return header{}, fmt.Errorf("header field is not lower-case: %s", h.Name)
		}
		if !httpguts.ValidHeaderFieldValue(h.Value) {
			return header{}, fmt.Errorf("invalid header field value for %s: %q", h.Name, h.Value)
		}
		if h.IsPseudo() {
			if readFirstRegularHeader {
				// all pseudo headers must appear before regular header fields, see section 4.3 of RFC 9114
				return header{}, fmt.Errorf("received pseudo header %s after a regular header field", h.Name)
			}
			var isResponsePseudoHeader bool // pseudo headers are either valid for requests or for responses
			var pseudoBit uint8
			switch h.Name {
			case ":path":
				pseudoBit = 1 << 0
				hdr.Path = h.Value
			case ":method":
				pseudoBit = 1 << 1
				hdr.Method = h.Value
			case ":authority":
				pseudoBit = 1 << 2
				hdr.Authority = h.Value
			case ":protocol":
				pseudoBit = 1 << 3
				hdr.Protocol = h.Value
			case ":scheme":
				pseudoBit = 1 << 4
				hdr.Scheme = h.Value
			case ":status":
				pseudoBit = 1 << 5
				hdr.Status = h.Value
				isResponsePseudoHeader = true
			default:
				return header{}, fmt.Errorf("unknown pseudo header: %s", h.Name)
			}
			if seenPseudo&pseudoBit != 0 {
				return header{}, fmt.Errorf("duplicate pseudo header: %s", h.Name)
			}
			seenPseudo |= pseudoBit
			if isRequest && isResponsePseudoHeader {
				return header{}, fmt.Errorf("invalid request pseudo header: %s", h.Name)
			}
			if !isRequest && !isResponsePseudoHeader {
				return header{}, fmt.Errorf("invalid response pseudo header: %s", h.Name)
			}
		} else {
			if !httpguts.ValidHeaderFieldName(h.Name) {
				return header{}, fmt.Errorf("invalid header field name: %q", h.Name)
			}
			for _, invalidField := range invalidHeaderFields {
				if h.Name == invalidField {
					return header{}, fmt.Errorf("invalid header field name: %q", h.Name)
				}
			}
			readFirstRegularHeader = true
			if !discardHeaders {
				addHeader(textproto.CanonicalMIMEHeaderKey(h.Name), h.Value)
			}
		}
	}
	hdr.ContentLength = -1
	if readContentLength {
		// use ParseUint instead of ParseInt, so that parsing fails on negative values
		cl, err := strconv.ParseUint(contentLengthStr, 10, 63)
		if err != nil {
			return header{}, fmt.Errorf("invalid content length: %w", err)
		}
		addHeader("Content-Length", contentLengthStr)
		hdr.ContentLength = int64(cl)
	}
	return hdr, nil
}

func parseTrailers(headers []qpack.HeaderField) (http.Header, error) {
	return parseTrailersIncremental(decodeFromSlice(headers), math.MaxInt)
}

func parseTrailersIncremental(decode qpack.DecodeFunc, sizeLimit int) (http.Header, error) {
	h := make(http.Header, 4)
	var valSlab []string
	addTrailer := func(canon, val string) {
		if existing, ok := h[canon]; ok {
			h[canon] = append(existing, val)
			return
		}
		if len(valSlab) == 0 {
			valSlab = make([]string, 4)
		}
		valSlab[0] = val
		h[canon] = valSlab[:1:1]
		valSlab = valSlab[1:]
	}
	for {
		field, err := decode()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, &qpackError{err: err}
		}
		sizeLimit -= len(field.Name) + len(field.Value) + 32
		if sizeLimit < 0 {
			return nil, errHeaderTooLarge
		}
		if canon, isCommon := commonCanonicalHeader[field.Name]; isCommon {
			if !httpguts.ValidHeaderFieldValue(field.Value) {
				return nil, fmt.Errorf("invalid header field value for %s: %q", field.Name, field.Value)
			}
			// RFC 9114 §4.2: the TE: trailers exception applies only to HTTP/3
			// request headers; TE is forbidden in trailers (see also RFC 9110 §6.5.1).
			if field.Name == "te" {
				return nil, fmt.Errorf("invalid header field name: %q", field.Name)
			}
			addTrailer(canon, field.Value)
			continue
		}
		if field.IsPseudo() {
			return nil, fmt.Errorf("http3: received pseudo header in trailer: %s", field.Name)
		}
		if !isLowerHeaderName(field.Name) {
			return nil, fmt.Errorf("header field is not lower-case: %s", field.Name)
		}
		if !httpguts.ValidHeaderFieldName(field.Name) {
			return nil, fmt.Errorf("invalid header field name: %q", field.Name)
		}
		if !httpguts.ValidHeaderFieldValue(field.Value) {
			return nil, fmt.Errorf("invalid header field value for %s: %q", field.Name, field.Value)
		}
		for _, invalidField := range invalidHeaderFields {
			if field.Name == invalidField {
				return nil, fmt.Errorf("invalid header field name: %q", field.Name)
			}
		}
		addTrailer(textproto.CanonicalMIMEHeaderKey(field.Name), field.Value)
	}
	return h, nil
}

func requestFromHeaders(headerFields []qpack.HeaderField) (*http.Request, error) {
	req, err := requestFromHeadersIncremental(decodeFromSlice(headerFields), math.MaxInt)
	if err != nil {
		return nil, err
	}
	return &req, nil
}

func requestFromHeadersIncremental(decode qpack.DecodeFunc, sizeLimit int) (http.Request, error) {
	hdr, err := parseHeadersIncremental(decode, true, sizeLimit)
	if err != nil {
		return http.Request{}, err
	}
	// concatenate cookie headers, see https://tools.ietf.org/html/rfc6265#section-5.4
	if len(hdr.Headers["Cookie"]) > 1 {
		hdr.Headers.Set("Cookie", strings.Join(hdr.Headers["Cookie"], "; "))
	}

	isConnect := hdr.Method == http.MethodConnect
	// Extended CONNECT, see https://datatracker.ietf.org/doc/html/rfc8441#section-4
	isExtendedConnected := isConnect && hdr.Protocol != ""
	if isExtendedConnected {
		if hdr.Scheme == "" || hdr.Path == "" || hdr.Authority == "" {
			return http.Request{}, errors.New("extended CONNECT: :scheme, :path and :authority must not be empty")
		}
	} else if isConnect {
		if hdr.Path != "" || hdr.Authority == "" { // normal CONNECT
			return http.Request{}, errors.New(":path must be empty and :authority must not be empty")
		}
	} else if len(hdr.Path) == 0 || len(hdr.Authority) == 0 || len(hdr.Method) == 0 {
		return http.Request{}, errors.New(":path, :authority and :method must not be empty")
	}

	if !isExtendedConnected && len(hdr.Protocol) > 0 {
		return http.Request{}, errors.New(":protocol must be empty")
	}

	var u *url.URL
	var requestURI string

	protocol := "HTTP/3.0"

	if isConnect {
		if isExtendedConnected {
			u, err = url.ParseRequestURI(hdr.Path)
			if err != nil {
				return http.Request{}, err
			}
			protocol = hdr.Protocol
		} else {
			u = &url.URL{Path: hdr.Path}
		}
		u.Scheme = hdr.Scheme
		u.Host = hdr.Authority
		requestURI = hdr.Authority
	} else {
		u, err = url.ParseRequestURI(hdr.Path)
		if err != nil {
			return http.Request{}, fmt.Errorf("invalid request URI: %w", err)
		}
		requestURI = hdr.Path
	}

	return http.Request{
		Method:        hdr.Method,
		URL:           u,
		Proto:         protocol,
		ProtoMajor:    3,
		ProtoMinor:    0,
		Header:        hdr.Headers,
		Body:          nil,
		ContentLength: hdr.ContentLength,
		Host:          hdr.Authority,
		RequestURI:    requestURI,
	}, nil
}

func hostnameFromURL(url *url.URL) string {
	if url != nil {
		return url.Host
	}
	return ""
}

// updateResponseFromHeaders sets up http.Response as an HTTP/3 response,
// using the decoded qpack header filed.
// It is only called for the HTTP header (and not the HTTP trailer).
// It takes an http.Response as an argument to allow the caller to set the trailer later on.
func updateResponseFromHeaders(rsp *http.Response, headerFields []qpack.HeaderField) error {
	return updateResponseFromHeadersIncremental(rsp, decodeFromSlice(headerFields), math.MaxInt)
}

func parseStatusCode(statusStr string) (int, string, error) {
	if len(statusStr) != 3 ||
		statusStr[0] < '1' || statusStr[0] > '9' ||
		statusStr[1] < '0' || statusStr[1] > '9' ||
		statusStr[2] < '0' || statusStr[2] > '9' {
		return 0, "", fmt.Errorf("invalid status code: %q", statusStr)
	}
	status := int(statusStr[0]-'0')*100 + int(statusStr[1]-'0')*10 + int(statusStr[2]-'0')
	if status >= 100 && status < 600 {
		return status, statusLineStrings[status-100], nil
	}
	return status, statusStr + " " + http.StatusText(status), nil
}

func updateResponseFromHeadersIncremental(rsp *http.Response, decode qpack.DecodeFunc, sizeLimit int) error {
	hdr, err := parseHeadersIncremental(decode, false, sizeLimit)
	if err != nil {
		return err
	}
	if hdr.Status == "" {
		return errors.New("missing status field")
	}
	rsp.Proto = "HTTP/3.0"
	rsp.ProtoMajor = 3
	rsp.Header = hdr.Headers
	processTrailers(rsp)
	rsp.ContentLength = hdr.ContentLength

	status, statusText, err := parseStatusCode(hdr.Status)
	if err != nil {
		return err
	}
	rsp.StatusCode = status
	rsp.Status = statusText
	return nil
}

// processTrailers initializes the rsp.Trailer map, and adds keys for every announced header value.
// The Trailer header is removed from the http.Response.Header map.
// It handles both duplicate as well as comma-separated values for the Trailer header.
// For example:
//
//	Trailer: Trailer1, Trailer2
//	Trailer: Trailer3
//
// Will result in a http.Response.Trailer map containing the keys "Trailer1", "Trailer2", "Trailer3".
func processTrailers(rsp *http.Response) {
	rawTrailers, ok := rsp.Header["Trailer"]
	if !ok {
		return
	}

	rsp.Trailer = make(http.Header)
	for _, rawVal := range rawTrailers {
		for _, val := range strings.Split(rawVal, ",") {
			rsp.Trailer[http.CanonicalHeaderKey(textproto.TrimString(val))] = nil
		}
	}
	delete(rsp.Header, "Trailer")
}
