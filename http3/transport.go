package http3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"

	utls "github.com/refraction-networking/utls"

	"golang.org/x/net/http/httpguts"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/internal/protocol"
)

// Settings are HTTP/3 settings that apply to the underlying connection.
type Settings struct {
	// Support for HTTP/3 datagrams (RFC 9297)
	EnableDatagrams bool
	// Extended CONNECT, RFC 9220
	EnableExtendedConnect bool
	// Other settings, defined by the application
	Other map[uint64]uint64
}

// RoundTripOpt are options for the Transport.RoundTripOpt method.
type RoundTripOpt struct {
	// OnlyCachedConn controls whether the Transport may create a new QUIC connection.
	// If set true and no cached connection is available, RoundTripOpt will return ErrNoCachedConn.
	OnlyCachedConn bool
}

type clientConn interface {
	OpenRequestStream(context.Context) (RequestStream, error)
	RoundTrip(*http.Request) (*http.Response, error)
}

type roundTripperWithCount struct {
	cancel     context.CancelFunc
	dialing    chan struct{} // closed as soon as quic.Dial(Early) returned
	dialErr    error
	conn       quic.EarlyConnection
	clientConn clientConn

	useCount atomic.Int64
}

func (r *roundTripperWithCount) Close() error {
	r.cancel()
	<-r.dialing
	if r.conn != nil {
		return r.conn.CloseWithError(0, "")
	}
	return nil
}

// Transport implements the http.RoundTripper interface
type Transport struct {
	// TLSClientConfig specifies the TLS configuration to use with
	// utls.Client. If nil, the default configuration is used.
	TLSClientConfig *utls.Config

	// QUICConfig is the quic.Config used for dialing new connections.
	// If nil, reasonable default values will be used.
	QUICConfig *quic.Config

	// Dial specifies an optional dial function for creating QUIC
	// connections for requests.
	// If Dial is nil, a UDPConn will be created at the first request
	// and will be reused for subsequent connections to other servers.
	Dial func(ctx context.Context, addr string, tlsCfg *utls.Config, cfg *quic.Config) (quic.EarlyConnection, error)

	// Enable support for HTTP/3 datagrams (RFC 9297).
	// If a QUICConfig is set, datagram support also needs to be enabled on the QUIC layer by setting EnableDatagrams.
	EnableDatagrams bool

	// Additional HTTP/3 settings.
	// It is invalid to specify any settings defined by RFC 9114 (HTTP/3) and RFC 9297 (HTTP Datagrams).
	AdditionalSettings map[uint64]uint64

	// MaxResponseHeaderBytes specifies a limit on how many response bytes are
	// allowed in the server's response header.
	// Zero means to use a default limit.
	MaxResponseHeaderBytes int64

	// DisableCompression, if true, prevents the Transport from requesting compression with an
	// "Accept-Encoding: gzip" request header when the Request contains no existing Accept-Encoding value.
	// If the Transport requests gzip on its own and gets a gzipped response, it's transparently
	// decoded in the Response.Body.
	// However, if the user explicitly requested gzip it is not automatically uncompressed.
	DisableCompression bool

	StreamHijacker    func(FrameType, quic.ConnectionTracingID, quic.Stream, error) (hijacked bool, err error)
	UniStreamHijacker func(StreamType, quic.ConnectionTracingID, quic.ReceiveStream, error) (hijacked bool)

	Logger *slog.Logger

	mutex       sync.Mutex
	transportMu sync.Mutex

	initOnce sync.Once
	initErr  error

	newClientConn func(quic.EarlyConnection) clientConn

	clients   map[string]*roundTripperWithCount
	transport *quic.Transport
}

var (
	_ http.RoundTripper = &Transport{}
	_ io.Closer         = &Transport{}
)

// Deprecated: RoundTripper was renamed to Transport.
type RoundTripper = Transport

// ErrNoCachedConn is returned when Transport.OnlyCachedConn is set
var ErrNoCachedConn = errors.New("http3: no cached connection was available")

func (t *Transport) init() error {
	if t.newClientConn == nil {
		t.newClientConn = func(conn quic.EarlyConnection) clientConn {
			return newClientConn(
				conn,
				t.EnableDatagrams,
				t.AdditionalSettings,
				t.StreamHijacker,
				t.UniStreamHijacker,
				t.MaxResponseHeaderBytes,
				t.DisableCompression,
				t.Logger,
			)
		}
	}
	if t.QUICConfig == nil {
		t.QUICConfig = defaultQuicConfig.Clone()
		t.QUICConfig.EnableDatagrams = t.EnableDatagrams
	} else {
		t.QUICConfig = t.QUICConfig.Clone()
	}
	if t.EnableDatagrams && !t.QUICConfig.EnableDatagrams {
		return errors.New("HTTP Datagrams enabled, but QUIC Datagrams disabled")
	}
	if len(t.QUICConfig.Versions) == 0 {
		t.QUICConfig.Versions = []quic.Version{protocol.SupportedVersions[0]}
	}
	if len(t.QUICConfig.Versions) != 1 {
		return errors.New("can only use a single QUIC version for dialing a HTTP/3 connection")
	}
	if t.QUICConfig.MaxIncomingStreams == 0 {
		t.QUICConfig.MaxIncomingStreams = -1 // don't allow any bidirectional streams
	}
	return nil
}

// RoundTripOpt is like RoundTrip, but takes options.
func (t *Transport) RoundTripOpt(req *http.Request, opt RoundTripOpt) (*http.Response, error) {
	rsp, bodyHandled, err := t.roundTripOpt(req, opt)
	if err != nil {
		if !bodyHandled && req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	return rsp, nil
}

func (t *Transport) roundTripOpt(req *http.Request, opt RoundTripOpt) (*http.Response, bool, error) {
	t.initOnce.Do(func() { t.initErr = t.init() })
	if t.initErr != nil {
		return nil, false, t.initErr
	}

	if req.URL == nil {
		return nil, false, errors.New("http3: nil Request.URL")
	}
	if req.URL.Scheme != "https" {
		return nil, false, fmt.Errorf("http3: unsupported protocol scheme: %s", req.URL.Scheme)
	}
	if req.URL.Host == "" {
		return nil, false, errors.New("http3: no Host in request URL")
	}
	if req.Header == nil {
		return nil, false, errors.New("http3: nil Request.Header")
	}
	if req.Method != "" && !validMethod(req.Method) {
		return nil, false, fmt.Errorf("http3: invalid method %q", req.Method)
	}
	for k, vv := range req.Header {
		if !httpguts.ValidHeaderFieldName(k) {
			return nil, false, fmt.Errorf("http3: invalid http header field name %q", k)
		}
		for _, v := range vv {
			if !httpguts.ValidHeaderFieldValue(v) {
				return nil, false, fmt.Errorf("http3: invalid http header field value %q for key %v", v, k)
			}
		}
	}

	trace := httptrace.ContextClientTrace(req.Context())
	hostname := authorityAddr(hostnameFromURL(req.URL))
	traceGetConn(trace, hostname)
	cl, isReused, err := t.getClient(req.Context(), hostname, opt.OnlyCachedConn)
	if err != nil {
		return nil, false, err
	}
	// Keep cl.useCount elevated until the response body finishes/closes on a
	// successful RoundTrip so CloseIdleConnections does not kill an active stream.
	releasedUseCount := false
	defer func() {
		if !releasedUseCount {
			t.releaseClientUseCount(hostname, cl)
		}
	}()

	select {
	case <-cl.dialing:
	case <-req.Context().Done():
		return nil, false, context.Cause(req.Context())
	}

	if cl.dialErr != nil {
		t.removeClient(hostname, cl)
		return nil, false, cl.dialErr
	}
	traceGotConn(trace, cl.conn, isReused)
	var rsp *http.Response
	var bodyHandled bool
	if cc, ok := cl.clientConn.(*ClientConn); ok {
		rsp, bodyHandled, err = cc.roundTripForTransport(req, &cl.useCount)
	} else {
		rsp, err = cl.clientConn.RoundTrip(req)
	}
	if err != nil {
		// request aborted due to context cancellation
		select {
		case <-req.Context().Done():
			return nil, bodyHandled, err
		default:
		}

		// Retry the request on a new connection if:
		// 1. it was sent on a reused connection,
		// 2. this connection is now closed,
		// 3. and the error is a timeout error.
		select {
		case <-cl.conn.Context().Done():
			t.removeClient(hostname, cl)
			if isReused {
				var nerr net.Error
				if errors.As(err, &nerr) && nerr.Timeout() {
					if retryReq, ok := prepareRetryRequest(req); ok {
						if !bodyHandled && retryReq != req && req.Body != nil {
							_ = req.Body.Close()
						}
						retryRsp, retryErr := t.RoundTripOpt(retryReq, opt)
						return retryRsp, true, retryErr
					}
				}
			}
			return nil, bodyHandled, err
		default:
			return nil, bodyHandled, err
		}
	}
	if _, ok := cl.clientConn.(*ClientConn); ok && rsp != nil && rsp.Body != nil {
		releasedUseCount = true
	}
	return rsp, bodyHandled, nil
}

func (t *Transport) releaseClientUseCount(hostname string, cl *roundTripperWithCount) {
	if cl.useCount.Add(-1) != 0 {
		return
	}
	select {
	case <-cl.dialing:
		return
	default:
	}
	// All waiters left while the shared dial is still in progress: cancel it
	// and evict the entry under t.mutex so no subsequent caller sees a canceled dial.
	t.mutex.Lock()
	if cl.useCount.Load() == 0 {
		select {
		case <-cl.dialing:
		default:
			if t.clients[hostname] == cl {
				delete(t.clients, hostname)
			}
			cl.cancel()
		}
	}
	t.mutex.Unlock()
}

// prepareRetryRequest returns a request safe to replay on a freshly dialed
// connection, or ok=false if req.Body may have been partially read/closed by
// the failed attempt or the request method is not idempotent.
func prepareRetryRequest(req *http.Request) (*http.Request, bool) {
	switch req.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
	default:
		if _, ok := req.Header["Idempotency-Key"]; !ok {
			if _, ok := req.Header["X-Idempotency-Key"]; !ok {
				return nil, false
			}
		}
	}
	if req.Body == nil || req.Body == http.NoBody {
		return req, true
	}
	if req.GetBody == nil {
		return nil, false
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, false
	}
	reqCopy := *req
	reqCopy.Body = body
	return &reqCopy, true
}

// RoundTrip does a round trip.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.RoundTripOpt(req, RoundTripOpt{})
}

func (t *Transport) getClient(ctx context.Context, hostname string, onlyCached bool) (rtc *roundTripperWithCount, isReused bool, err error) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	if t.clients == nil {
		t.clients = make(map[string]*roundTripperWithCount)
	}

	cl, ok := t.clients[hostname]
	if ok {
		select {
		case <-cl.dialing:
			if cl.dialErr != nil {
				delete(t.clients, hostname)
				ok = false
			}
		default:
		}
	}
	if !ok {
		if onlyCached {
			return nil, false, ErrNoCachedConn
		}
		dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		cl = &roundTripperWithCount{
			dialing: make(chan struct{}),
			cancel:  cancel,
		}
		go func() {
			dialingClosed := false
			defer func() {
				if !dialingClosed {
					close(cl.dialing)
				}
			}()
			defer cancel()
			conn, rt, err := t.dial(dialCtx, hostname)
			if err != nil {
				cl.dialErr = err
				dialingClosed = true
				close(cl.dialing)
				t.removeClient(hostname, cl)
				return
			}
			// Serialize publishing the dialed connection against eviction in
			// releaseUseCount / Close / CloseIdleConnections so a connection
			// dialed after eviction is closed immediately rather than leaked.
			t.mutex.Lock()
			evicted := t.clients[hostname] != cl
			if evicted {
				cl.dialErr = context.Canceled
			} else {
				cl.conn = conn
				cl.clientConn = rt
			}
			dialingClosed = true
			close(cl.dialing)
			t.mutex.Unlock()
			if evicted {
				_ = conn.CloseWithError(0, "")
			}
		}()
		t.clients[hostname] = cl
	}
	select {
	case <-cl.dialing:
		if cl.dialErr != nil {
			delete(t.clients, hostname)
			return nil, false, cl.dialErr
		}
		select {
		case <-cl.conn.HandshakeComplete():
			isReused = true
		default:
		}
	default:
	}
	cl.useCount.Add(1)
	return cl, isReused, nil
}

func (t *Transport) dial(ctx context.Context, hostname string) (quic.EarlyConnection, clientConn, error) {
	var tlsConf *utls.Config
	if t.TLSClientConfig == nil {
		tlsConf = &utls.Config{}
	} else {
		tlsConf = t.TLSClientConfig.Clone()
	}
	if tlsConf.ServerName == "" {
		sni, _, err := net.SplitHostPort(hostname)
		if err != nil {
			// It's ok if net.SplitHostPort returns an error - it could be a hostname/IP address without a port.
			sni = hostname
		}
		tlsConf.ServerName = sni
	}
	// Replace existing ALPNs by H3
	tlsConf.NextProtos = []string{versionToALPN(t.QUICConfig.Versions[0])}

	dial := t.Dial
	if dial == nil {
		t.transportMu.Lock()
		if t.transport == nil {
			udpConn, err := net.ListenUDP("udp", nil)
			if err != nil {
				t.transportMu.Unlock()
				return nil, nil, err
			}
			t.transport = &quic.Transport{Conn: udpConn}
		}
		tr := t.transport
		t.transportMu.Unlock()
		dial = func(ctx context.Context, addr string, tlsCfg *utls.Config, cfg *quic.Config) (quic.EarlyConnection, error) {
			network := "udp"
			udpAddr, err := t.resolveUDPAddr(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			trace := httptrace.ContextClientTrace(ctx)
			traceConnectStart(trace, network, udpAddr.String())
			traceTLSHandshakeStart(trace)
			conn, err := tr.DialEarly(ctx, udpAddr, tlsCfg, cfg)
			var state utls.ConnectionState
			if conn != nil {
				state = conn.ConnectionState().TLS
			}
			traceTLSHandshakeDone(trace, state, err)
			traceConnectDone(trace, network, udpAddr.String(), err)
			return conn, err
		}
	}
	conn, err := dial(ctx, hostname, tlsConf, t.QUICConfig)
	if err != nil {
		return nil, nil, err
	}
	return conn, t.newClientConn(conn), nil
}

func (t *Transport) resolveUDPAddr(ctx context.Context, network, addr string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort(network, portStr)
	if err != nil {
		return nil, err
	}
	resolver := net.DefaultResolver
	ipAddrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs := addrList(ipAddrs)
	ip := addrs.forResolve(network, addr)
	return &net.UDPAddr{IP: ip.IP, Port: port, Zone: ip.Zone}, nil
}

func (t *Transport) removeClient(hostname string, cl *roundTripperWithCount) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	if t.clients == nil {
		return
	}
	if t.clients[hostname] == cl {
		delete(t.clients, hostname)
	}
}

// NewClientConn creates a new HTTP/3 client connection on top of a QUIC connection.
// Most users should use RoundTrip instead of creating a connection directly.
// Specifically, it is not needed to perform GET, POST, HEAD and CONNECT requests.
//
// Obtaining a ClientConn is only needed for more advanced use cases, such as
// using Extended CONNECT for WebTransport or the various MASQUE protocols.
func (t *Transport) NewClientConn(conn quic.Connection) *ClientConn {
	return newClientConn(
		conn,
		t.EnableDatagrams,
		t.AdditionalSettings,
		t.StreamHijacker,
		t.UniStreamHijacker,
		t.MaxResponseHeaderBytes,
		t.DisableCompression,
		t.Logger,
	)
}

// Close closes the QUIC connections that this Transport has used.
func (t *Transport) Close() error {
	t.mutex.Lock()
	clients := t.clients
	t.clients = nil
	t.mutex.Unlock()

	var firstErr error
	for _, cl := range clients {
		if err := cl.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	t.transportMu.Lock()
	tr := t.transport
	t.transport = nil
	t.transportMu.Unlock()
	if tr != nil {
		if err := tr.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := tr.Conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func validMethod(method string) bool {
	/*
				     Method         = "OPTIONS"                ; Section 9.2
		   		                    | "GET"                    ; Section 9.3
		   		                    | "HEAD"                   ; Section 9.4
		   		                    | "POST"                   ; Section 9.5
		   		                    | "PUT"                    ; Section 9.6
		   		                    | "DELETE"                 ; Section 9.7
		   		                    | "TRACE"                  ; Section 9.8
		   		                    | "CONNECT"                ; Section 9.9
		   		                    | extension-method
		   		   extension-method = token
		   		     token          = 1*<any CHAR except CTLs or separators>
	*/
	return len(method) > 0 && strings.IndexFunc(method, isNotToken) == -1
}

// copied from net/http/http.go
func isNotToken(r rune) bool {
	return !httpguts.IsTokenRune(r)
}

// CloseIdleConnections closes any QUIC connections in the transport's pool that are currently idle.
// An idle connection is one that was previously used for requests but is now sitting unused.
// This method does not interrupt any connections currently in use.
// It also does not affect connections obtained via NewClientConn.
func (t *Transport) CloseIdleConnections() {
	t.mutex.Lock()
	var idle []*roundTripperWithCount
	for hostname, cl := range t.clients {
		if cl.useCount.Load() == 0 {
			idle = append(idle, cl)
			delete(t.clients, hostname)
		}
	}
	t.mutex.Unlock()
	for _, cl := range idle {
		_ = cl.Close()
	}
}
