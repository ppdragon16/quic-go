package http3

import (
	"bytes"
	"context"
	xtls "crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/internal/protocol"
	quicpool "github.com/daeuniverse/quic-go/pool"
	"github.com/daeuniverse/quic-go/quicvarint"

	"github.com/quic-go/qpack"
)

// Connection is an HTTP/3 connection.
// It has all methods from the quic.Connection expect for AcceptStream, AcceptUniStream,
// SendDatagram and ReceiveDatagram.
type Connection interface {
	OpenStream() (quic.Stream, error)
	OpenStreamSync(context.Context) (quic.Stream, error)
	OpenUniStream() (quic.SendStream, error)
	OpenUniStreamSync(context.Context) (quic.SendStream, error)
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	CloseWithError(quic.ApplicationErrorCode, string) error
	Context() context.Context
	ConnectionState() quic.ConnectionState

	// ReceivedSettings returns a channel that is closed once the client's SETTINGS frame was received.
	ReceivedSettings() <-chan struct{}
	// Settings returns the settings received on this connection.
	Settings() *Settings
}

type connection struct {
	quic.Connection
	ctx context.Context

	perspective protocol.Perspective
	logger      *slog.Logger

	enableDatagrams bool

	decoder *qpack.Decoder

	streamMx         sync.Mutex
	streams          map[protocol.StreamID]*datagrammer
	streamsDeleteGen atomic.Uint64
	activeStreams    int
	datagramRecvErr  error

	settings         *Settings
	receivedSettings chan struct{}

	idleTimeout  time.Duration
	idleTimer    *time.Timer
	idleTimerGen uint64
	closed       bool

	// Cached immutable TLS state (after handshake completes) and formatted
	// remote UDP address to avoid per-request locks and heap allocations.
	cachedTLSState   atomic.Pointer[xtls.ConnectionState]
	cachedRemoteAddr atomic.Pointer[cachedUDPAddr]
}

type cachedUDPAddr struct {
	ip   net.IP
	port int
	zone string
	str  string
}

func (c *connection) tlsConnectionState() *xtls.ConnectionState {
	if st := c.cachedTLSState.Load(); st != nil {
		return st
	}
	connState := c.Connection.ConnectionState().TLS
	st := &xtls.ConnectionState{
		Version:                    connState.Version,
		HandshakeComplete:          connState.HandshakeComplete,
		DidResume:                  connState.DidResume,
		CipherSuite:                connState.CipherSuite,
		NegotiatedProtocol:         connState.NegotiatedProtocol,
		NegotiatedProtocolIsMutual: connState.NegotiatedProtocolIsMutual,
		ServerName:                 connState.ServerName,
		PeerCertificates:           connState.PeerCertificates,
	}
	if connState.HandshakeComplete {
		c.cachedTLSState.Store(st)
	}
	return st
}

func (c *connection) remoteAddrString() string {
	addr := c.Connection.RemoteAddr()
	if u, ok := addr.(*net.UDPAddr); ok {
		if cur := c.cachedRemoteAddr.Load(); cur != nil &&
			cur.port == u.Port && cur.zone == u.Zone && bytes.Equal(cur.ip, u.IP) {
			return cur.str
		}
		s := u.String()
		ipCopy := make(net.IP, len(u.IP))
		copy(ipCopy, u.IP)
		c.cachedRemoteAddr.Store(&cachedUDPAddr{
			ip:   ipCopy,
			port: u.Port,
			zone: u.Zone,
			str:  s,
		})
		return s
	}
	if addr == nil {
		return ""
	}
	return addr.String()
}

func newConnection(
	ctx context.Context,
	quicConn quic.Connection,
	enableDatagrams bool,
	perspective protocol.Perspective,
	logger *slog.Logger,
	idleTimeout time.Duration,
) *connection {
	c := &connection{}
	initConnection(c, ctx, quicConn, enableDatagrams, perspective, logger, idleTimeout)
	return c
}

// initConnection initializes c in place so callers embedding connection by
// value (ClientConn) never copy streamMx or capture a temporary pointer in
// context.AfterFunc / idleTimer callbacks.
func initConnection(
	c *connection,
	ctx context.Context,
	quicConn quic.Connection,
	enableDatagrams bool,
	perspective protocol.Perspective,
	logger *slog.Logger,
	idleTimeout time.Duration,
) {
	c.ctx = ctx
	c.Connection = quicConn
	c.perspective = perspective
	c.logger = logger
	c.idleTimeout = idleTimeout
	c.enableDatagrams = enableDatagrams
	c.decoder = qpack.NewDecoder()
	c.receivedSettings = make(chan struct{})
	if enableDatagrams {
		c.streams = make(map[protocol.StreamID]*datagrammer)
		if ctx != nil && ctx.Done() != nil {
			context.AfterFunc(ctx, func() {
				err := context.Cause(ctx)
				if err == nil {
					err = ctx.Err()
				}
				c.failAllDatagramReceivers(err)
			})
		}
	}
	if idleTimeout > 0 {
		gen := c.idleTimerGen
		c.idleTimer = time.AfterFunc(idleTimeout, func() { c.onIdleTimer(gen) })
	}
}

func (c *connection) onIdleTimer(gen uint64) {
	c.streamMx.Lock()
	if c.closed || c.activeStreams > 0 || c.idleTimerGen != gen {
		c.streamMx.Unlock()
		return
	}
	c.closed = true
	c.streamMx.Unlock()
	c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "idle timeout")
}

func (c *connection) stopIdleTimer() {
	c.streamMx.Lock()
	c.closed = true
	c.idleTimerGen++
	if c.idleTimer != nil {
		c.idleTimer.Stop()
	}
	c.streamMx.Unlock()
}

func (c *connection) clearStream(id quic.StreamID) {
	c.streamMx.Lock()
	var dg *datagrammer
	if c.streams != nil {
		dg = c.streams[id]
		if dg != nil {
			delete(c.streams, id)
			c.streamsDeleteGen.Add(1)
		}
	}
	if c.activeStreams > 0 {
		c.activeStreams--
	}
	if !c.closed && c.idleTimeout > 0 && c.activeStreams == 0 {
		if c.idleTimer != nil {
			c.idleTimer.Stop()
		}
		c.idleTimerGen++
		gen := c.idleTimerGen
		c.idleTimer = time.AfterFunc(c.idleTimeout, func() { c.onIdleTimer(gen) })
	}
	c.streamMx.Unlock()
	if dg != nil {
		dg.releaseQueued()
	}
}

func (c *connection) wrapRequestStream(
	trace *httptrace.ClientTrace,
	str quic.Stream,
	requestWriter *requestWriter,
	disableCompression bool,
	maxHeaderBytes uint64,
	withDatagrams bool,
	withInlineResponse bool,
) *requestStream {
	if withDatagrams && c.enableDatagrams {
		drs := &datagramRequestStream{
			rs: requestStream{
				requestWriter:      requestWriter,
				decoder:            c.decoder,
				disableCompression: disableCompression,
				maxHeaderBytes:     maxHeaderBytes,
				trace:              trace,
			},
		}
		initStreamDatagrammer(c, &drs.inlineDatagram, str.StreamID())
		datagrams := &drs.inlineDatagram
		c.streamMx.Lock()
		c.streams[str.StreamID()] = datagrams
		c.activeStreams++
		recvErr := c.datagramRecvErr
		c.streamMx.Unlock()
		if recvErr != nil {
			datagrams.SetReceiveError(recvErr)
		}
		initStateTrackingStream(&drs.inlineState, str, c, datagrams)
		qstr := &drs.inlineState
		drs.rs.stream = stream{
			Stream:          qstr,
			conn:            c,
			fp:              frameParser{r: qstr, conn: c},
			datagrams:       datagrams,
			trailerRsp:      &drs.inlineResponse,
			maxTrailerBytes: maxHeaderBytes,
		}
		drs.rs.response = &drs.inlineResponse
		return &drs.rs
	}
	if withInlineResponse {
		frs := &fullRequestStream{
			rs: requestStream{
				stream: stream{
					Stream:          str,
					conn:            c,
					fp:              frameParser{r: str, conn: c},
					maxTrailerBytes: maxHeaderBytes,
				},
				requestWriter:      requestWriter,
				decoder:            c.decoder,
				disableCompression: disableCompression,
				maxHeaderBytes:     maxHeaderBytes,
				trace:              trace,
			},
		}
		frs.rs.trailerRsp = &frs.inlineResponse
		frs.rs.response = &frs.inlineResponse
		return &frs.rs
	}
	return &requestStream{
		stream: stream{
			Stream:          str,
			conn:            c,
			fp:              frameParser{r: str, conn: c},
			maxTrailerBytes: maxHeaderBytes,
		},
		requestWriter:      requestWriter,
		decoder:            c.decoder,
		disableCompression: disableCompression,
		maxHeaderBytes:     maxHeaderBytes,
		trace:              trace,
	}
}

func (c *connection) openRequestStream(
	ctx context.Context,
	requestWriter *requestWriter,
	disableCompression bool,
	maxHeaderBytes uint64,
) (*requestStream, error) {
	return c.openRequestStreamWithMode(ctx, requestWriter, disableCompression, maxHeaderBytes, c.enableDatagrams, true)
}

func (c *connection) openRequestStreamNoDatagrams(
	ctx context.Context,
	requestWriter *requestWriter,
	disableCompression bool,
	maxHeaderBytes uint64,
) (*requestStream, error) {
	return c.openRequestStreamWithMode(ctx, requestWriter, disableCompression, maxHeaderBytes, false, false)
}

func (c *connection) openRequestStreamWithMode(
	ctx context.Context,
	requestWriter *requestWriter,
	disableCompression bool,
	maxHeaderBytes uint64,
	withDatagrams bool,
	withInlineResponse bool,
) (*requestStream, error) {
	str, err := c.Connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return c.wrapRequestStream(httptrace.ContextClientTrace(ctx), str, requestWriter, disableCompression, maxHeaderBytes, withDatagrams, withInlineResponse), nil
}

func (c *connection) tryOpenRequestStream(
	requestWriter *requestWriter,
	disableCompression bool,
	maxHeaderBytes uint64,
) (*requestStream, error) {
	return c.tryOpenRequestStreamWithMode(requestWriter, disableCompression, maxHeaderBytes, c.enableDatagrams, true)
}

func (c *connection) tryOpenRequestStreamNoDatagrams(
	requestWriter *requestWriter,
	disableCompression bool,
	maxHeaderBytes uint64,
) (*requestStream, error) {
	return c.tryOpenRequestStreamWithMode(requestWriter, disableCompression, maxHeaderBytes, false, false)
}

func (c *connection) tryOpenRequestStreamWithMode(
	requestWriter *requestWriter,
	disableCompression bool,
	maxHeaderBytes uint64,
	withDatagrams bool,
	withInlineResponse bool,
) (*requestStream, error) {
	str, err := c.Connection.OpenStream()
	if err != nil {
		var ptrErr *quic.StreamLimitReachedError
		var valErr quic.StreamLimitReachedError
		if errors.As(err, &ptrErr) || errors.As(err, &valErr) {
			return nil, ErrNoMoreStreams
		}
		return nil, err
	}
	return c.wrapRequestStream(nil, str, requestWriter, disableCompression, maxHeaderBytes, withDatagrams, withInlineResponse), nil
}

func (c *connection) decodeTrailers(r io.Reader, l, maxHeaderBytes uint64) (http.Header, error) {
	if l > maxHeaderBytes {
		return nil, fmt.Errorf("HEADERS frame too large: %d bytes (max: %d)", l, maxHeaderBytes)
	}

	b, pooled := getQPACKDecodeBuf(l)
	defer putQPACKDecodeBuf(b, pooled)
	if _, err := io.ReadFull(r, b); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	hdrs, err := parseTrailersIncremental(c.decoder.Decode(b), int(maxHeaderBytes))
	if err != nil {
		var qpackErr *qpackError
		if errors.As(err, &qpackErr) {
			c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeQPACKDecompressionFailed), err.Error())
		}
		return nil, err
	}
	return hdrs, nil
}

func (c *connection) acceptStream(ctx context.Context) (quic.Stream, *datagrammer, error) {
	str, err := c.AcceptStream(ctx)
	if err != nil {
		return nil, nil, err
	}
	var datagrams *datagrammer
	var setter errorSetter
	if c.enableDatagrams {
		datagrams = c.newStreamDatagrammer(str.StreamID())
		setter = datagrams
	}
	if c.perspective == protocol.PerspectiveServer && (c.enableDatagrams || c.idleTimeout > 0) {
		c.registerAcceptedStream(str.StreamID(), datagrams)
		str = newStateTrackingStream(str, c, setter)
	}
	return str, datagrams, nil
}

// serverStream co-locates all per-request HTTP/3 server wrappers inside a
// single heap allocation so hijacked streams (e.g. MASQUE) avoid 4 separate
// allocations while still allowing responseWriter to be returned/collected.
type serverStream struct {
	stream
	inlineState    stateTrackingStream
	inlineDatagram datagrammer
	inlineBody     body
}

func (c *connection) acceptServerStream(ctx context.Context) (*serverStream, error) {
	str, err := c.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	ss := &serverStream{}
	var datagrams *datagrammer
	var setter errorSetter
	if c.enableDatagrams {
		initStreamDatagrammer(c, &ss.inlineDatagram, str.StreamID())
		datagrams = &ss.inlineDatagram
		setter = datagrams
	}
	qstr := str
	if c.perspective == protocol.PerspectiveServer && (c.enableDatagrams || c.idleTimeout > 0) {
		c.registerAcceptedStream(str.StreamID(), datagrams)
		initStateTrackingStream(&ss.inlineState, str, c, setter)
		qstr = &ss.inlineState
	}
	ss.stream = stream{
		Stream:    qstr,
		conn:      c,
		fp:        frameParser{r: qstr, conn: c},
		datagrams: datagrams,
	}
	return ss, nil
}

func (c *connection) registerAcceptedStream(strID protocol.StreamID, datagrams *datagrammer) {
	c.streamMx.Lock()
	c.activeStreams++
	var recvErr error
	if c.enableDatagrams {
		c.streams[strID] = datagrams
		recvErr = c.datagramRecvErr
	}
	if c.idleTimeout > 0 && c.activeStreams == 1 {
		c.idleTimerGen++
		if c.idleTimer != nil {
			c.idleTimer.Stop()
		}
	}
	c.streamMx.Unlock()
	if datagrams != nil && recvErr != nil {
		datagrams.SetReceiveError(recvErr)
	}
}

func (c *connection) CloseWithError(code quic.ApplicationErrorCode, msg string) error {
	c.stopIdleTimer()
	return c.Connection.CloseWithError(code, msg)
}

func (c *connection) handleUnidirectionalStreams(hijack func(StreamType, quic.ConnectionTracingID, quic.ReceiveStream, error) (hijacked bool)) {
	var (
		rcvdControlStr      atomic.Bool
		rcvdQPACKEncoderStr atomic.Bool
		rcvdQPACKDecoderStr atomic.Bool
	)

	for {
		str, err := c.Connection.AcceptUniStream(context.Background())
		if err != nil {
			if c.logger != nil {
				c.logger.Debug("accepting unidirectional stream failed", "error", err)
			}
			return
		}

		go func(str quic.ReceiveStream) {
			streamType, err := quicvarint.Read(quicvarint.NewReader(str))
			if err != nil {
				if hijack != nil {
					id, _ := c.Connection.Context().Value(quic.ConnectionTracingKey).(quic.ConnectionTracingID)
					if hijack(StreamType(streamType), id, str, err) {
						return
					}
				}
				if c.logger != nil {
					c.logger.Debug("reading stream type on stream failed", "stream ID", str.StreamID(), "error", err)
				}
				return
			}
			// We're only interested in the control stream here.
			switch streamType {
			case streamTypeControlStream:
			case streamTypeQPACKEncoderStream:
				if isFirst := rcvdQPACKEncoderStr.CompareAndSwap(false, true); !isFirst {
					c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "duplicate QPACK encoder stream")
				}
				// Our QPACK implementation doesn't use the dynamic table yet.
				return
			case streamTypeQPACKDecoderStream:
				if isFirst := rcvdQPACKDecoderStr.CompareAndSwap(false, true); !isFirst {
					c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "duplicate QPACK decoder stream")
				}
				// Our QPACK implementation doesn't use the dynamic table yet.
				return
			case streamTypePushStream:
				switch c.perspective {
				case protocol.PerspectiveClient:
					// we never increased the Push ID, so we don't expect any push streams
					c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
				case protocol.PerspectiveServer:
					// only the server can push
					c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "")
				}
				return
			default:
				if hijack != nil {
					id, _ := c.Connection.Context().Value(quic.ConnectionTracingKey).(quic.ConnectionTracingID)
					if hijack(
						StreamType(streamType),
						id,
						str,
						nil,
					) {
						return
					}
				}
				str.CancelRead(quic.StreamErrorCode(ErrCodeStreamCreationError))
				return
			}
			// Only a single control stream is allowed.
			if isFirstControlStr := rcvdControlStr.CompareAndSwap(false, true); !isFirstControlStr {
				c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "duplicate control stream")
				return
			}
			fp := &frameParser{conn: c.Connection, r: str, dontSkipUnknown: true}
			f, err := fp.ParseNext()
			if err != nil {
				errCode := ErrCodeFrameError
				var se settingsError
				if errors.Is(err, io.EOF) {
					errCode = ErrCodeClosedCriticalStream
				} else if errors.As(err, &se) {
					errCode = ErrCodeSettingsError
				}
				c.Connection.CloseWithError(quic.ApplicationErrorCode(errCode), "")
				if c.enableDatagrams {
					c.failAllDatagramReceivers(err)
				}
				return
			}
			sf, ok := f.(*settingsFrame)
			if !ok {
				c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeMissingSettings), "")
				if c.enableDatagrams {
					c.failAllDatagramReceivers(errors.New("http3: missing SETTINGS frame"))
				}
				return
			}
			c.settings = &Settings{
				EnableDatagrams:       sf.Datagram,
				EnableExtendedConnect: sf.ExtendedConnect,
				Other:                 sf.Other,
			}
			close(c.receivedSettings)
			if !c.enableDatagrams {
				return
			}
			if !sf.Datagram {
				c.failAllDatagramReceivers(errors.New("http3: peer did not enable datagrams"))
				return
			}
			// If datagram support was enabled on our side as well as on the server side,
			// we can expect it to have been negotiated both on the transport and on the HTTP/3 layer.
			// Note: ConnectionState() will block until the handshake is complete (relevant when using 0-RTT).
			if !c.Connection.ConnectionState().SupportsDatagrams {
				c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeSettingsError), "missing QUIC Datagram support")
				c.failAllDatagramReceivers(errors.New("http3: missing QUIC Datagram support"))
				return
			}
			if err := c.receiveDatagrams(); err != nil {
				if c.logger != nil {
					c.logger.Debug("receiving datagrams failed", "error", err)
				}
			}
		}(str)
	}
}

type prefixDatagramSender interface {
	SendDatagramWithPrefix(prefix, payload []byte) error
}

func initStreamDatagrammer(c *connection, d *datagrammer, streamID protocol.StreamID) {
	// Quarter-stream-ID varint prefix is immutable for the lifetime of the stream.
	// Pre-encoding it inline inside datagrammer avoids per-stream closure and
	// prefix-slice allocations as well as per-datagram stack-buffer escapes.
	*d = datagrammer{conn: c}
	if s, ok := c.Connection.(prefixDatagramSender); ok {
		d.prefixSender = s
	}
	prefix := quicvarint.Append(d.prefixBuf[:0], uint64(streamID/4))
	d.prefixLen = uint8(len(prefix))
	d.prefixBuf[d.prefixLen] = 0
}

func (c *connection) newStreamDatagrammer(streamID protocol.StreamID) *datagrammer {
	d := &datagrammer{}
	initStreamDatagrammer(c, d, streamID)
	return d
}

func (c *connection) sendDatagramWithPrefix(prefix, b []byte) error {
	buf := quicpool.GetBuffer(len(prefix) + len(b))
	data := append(buf[:0], prefix...)
	data = append(data, b...)
	err := c.Connection.SendDatagram(data)
	quicpool.PutBuffer(buf)
	return err
}

func (c *connection) failAllDatagramReceivers(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	c.streamMx.Lock()
	if c.datagramRecvErr == nil {
		c.datagramRecvErr = err
	} else {
		err = c.datagramRecvErr
	}
	var dgs []*datagrammer
	for _, dg := range c.streams {
		if dg != nil {
			dgs = append(dgs, dg)
		}
	}
	c.streamsDeleteGen.Add(1)
	c.streamMx.Unlock()
	for _, dg := range dgs {
		dg.SetReceiveError(err)
	}
}

func (c *connection) ReleaseDatagram(data []byte) {
	c.Connection.ReleaseDatagram(data)
}

func (c *connection) receiveDatagrams() error {
	var cache [8]struct {
		id    protocol.StreamID
		dg    *datagrammer
		valid bool
	}
	cacheGen := c.streamsDeleteGen.Load()
	for {
		b, err := c.Connection.ReceiveDatagram(context.Background())
		if err != nil {
			c.failAllDatagramReceivers(err)
			return err
		}
		quarterStreamID, n, err := quicvarint.Parse(b)
		if err != nil {
			c.Connection.ReleaseDatagram(b)
			c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeDatagramError), "")
			derr := fmt.Errorf("could not read quarter stream id: %w", err)
			c.failAllDatagramReceivers(derr)
			return derr
		}
		if quarterStreamID > maxQuarterStreamID {
			c.Connection.ReleaseDatagram(b)
			c.Connection.CloseWithError(quic.ApplicationErrorCode(ErrCodeDatagramError), "")
			derr := fmt.Errorf("invalid quarter stream id: %d", quarterStreamID)
			c.failAllDatagramReceivers(derr)
			return derr
		}
		streamID := protocol.StreamID(4 * quarterStreamID)
		slot := int(quarterStreamID & 7)
		var dg *datagrammer
		if gen := c.streamsDeleteGen.Load(); gen != cacheGen {
			clear(cache[:])
			cacheGen = gen
		} else if e := &cache[slot]; e.valid && e.id == streamID {
			dg = e.dg
		}
		if dg == nil {
			c.streamMx.Lock()
			var ok bool
			dg, ok = c.streams[streamID]
			genAtLookup := c.streamsDeleteGen.Load()
			c.streamMx.Unlock()
			if !ok || dg == nil {
				// The stream is not registered (yet) or datagrams are disabled:
				// the datagram cannot be routed, but dropping the receive loop
				// would silently kill datagram delivery for every other stream.
				c.Connection.ReleaseDatagram(b)
				continue
			}
			if genAtLookup == cacheGen {
				cache[slot] = struct {
					id    protocol.StreamID
					dg    *datagrammer
					valid bool
				}{id: streamID, dg: dg, valid: true}
			} else if c.streamsDeleteGen.Load() == genAtLookup {
				clear(cache[:])
				cacheGen = genAtLookup
				cache[slot] = struct {
					id    protocol.StreamID
					dg    *datagrammer
					valid bool
				}{id: streamID, dg: dg, valid: true}
			}
		}
		// Keep the pooled buffer's cap: ReleaseDatagram only returns buffers
		// whose cap is MaxPacketBufferSize, and b[n:] would shrink it. Move
		// the payload to the front instead.
		payload := b[:copy(b, b[n:])]
		if !dg.enqueue(payload) {
			c.Connection.ReleaseDatagram(payload)
		}
	}
}

// ReceivedSettings returns a channel that is closed once the peer's SETTINGS frame was received.
// Settings can be optained from the Settings method after the channel was closed.
func (c *connection) ReceivedSettings() <-chan struct{} { return c.receivedSettings }

// Settings returns the settings received on this connection.
// It is only valid to call this function after the channel returned by ReceivedSettings was closed.
func (c *connection) Settings() *Settings { return c.settings }

// Context returns the context of the underlying QUIC connection.
func (c *connection) Context() context.Context { return c.ctx }
