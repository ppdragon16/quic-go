package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/testdata"
	"github.com/daeuniverse/quic-go/quicvarint"
	"github.com/quic-go/qpack"
	tls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"
)

type fakePrefixConn struct {
	quic.Connection
	gotPrefix  []byte
	gotPayload []byte
}

func (f *fakePrefixConn) SendDatagramWithPrefix(prefix, payload []byte) error {
	f.gotPrefix = append(f.gotPrefix[:0], prefix...)
	f.gotPayload = append(f.gotPayload[:0], payload...)
	return nil
}

type fakeSendOnlyConn struct {
	quic.Connection
	got []byte
}

func (f *fakeSendOnlyConn) SendDatagram(b []byte) error {
	f.got = append(f.got[:0], b...)
	return nil
}

type fakeOpenStreamConn struct {
	quic.Connection
	openErr error
}

func (f *fakeOpenStreamConn) OpenStream() (quic.Stream, error) {
	return nil, f.openErr
}

func assertDecodedHTTPDatagram(t *testing.T, wire []byte, wantQID uint64, wantCID uint64, wantPayload []byte) {
	t.Helper()
	gotQID, n1, err := quicvarint.Parse(wire)
	require.NoError(t, err)
	require.Equal(t, wantQID, gotQID)

	gotCID, n2, err := quicvarint.Parse(wire[n1:])
	require.NoError(t, err)
	require.Equal(t, wantCID, gotCID)

	if len(wantPayload) == 0 {
		require.Empty(t, wire[n1+n2:])
		return
	}
	require.Equal(t, wantPayload, wire[n1+n2:])
}

func TestSendDatagramWithContextIDWireFormatAndAllocs(t *testing.T) {
	t.Run("prefixSender path", func(t *testing.T) {
		fc := &fakePrefixConn{}
		c := &connection{Connection: fc}
		const streamID = protocol.StreamID(256) // quarter_stream_id = 64 (2-byte varint)
		d := c.newStreamDatagrammer(streamID)
		str := newStream(nil, c, d, nil)

		payload := []byte("hello masque")
		for _, cid := range []byte{0x00, 0x07, 0x42, 0xff} {
			require.NoError(t, str.SendDatagramWithContextID(cid, payload))
			wire := append(append([]byte(nil), fc.gotPrefix...), fc.gotPayload...)
			assertDecodedHTTPDatagram(t, wire, uint64(streamID/4), uint64(cid), payload)
		}

		// Max 8-byte quarter-stream-ID varint + empty payload + 0x00 / 0x42 context ID.
		const maxStreamID = protocol.StreamID(maxQuarterStreamID * 4)
		dMax := c.newStreamDatagrammer(maxStreamID)
		strMax := newStream(nil, c, dMax, nil)
		for _, cid := range []byte{0x00, 0x42} {
			require.NoError(t, strMax.SendDatagramWithContextID(cid, nil))
			wire := append(append([]byte(nil), fc.gotPrefix...), fc.gotPayload...)
			assertDecodedHTTPDatagram(t, wire, maxQuarterStreamID, uint64(cid), nil)
		}

		// Capped capacity check: appending on prefix inside Send must not corrupt prefixBuf[prefixLen].
		appendSpy := &appendPrefixConn{}
		cSpy := &connection{Connection: appendSpy}
		dSpy := cSpy.newStreamDatagrammer(0)
		strSpy := newStream(nil, cSpy, dSpy, nil)
		require.NoError(t, strSpy.SendDatagram([]byte{0x99}))
		require.NoError(t, strSpy.SendDatagramWithContextID(0x00, payload))
		wire := append(append([]byte(nil), appendSpy.gotPrefix...), appendSpy.gotPayload...)
		assertDecodedHTTPDatagram(t, wire, 0, 0, payload)

		allocs := testing.AllocsPerRun(200, func() {
			if err := str.SendDatagramWithContextID(0x00, payload); err != nil {
				t.Fatal(err)
			}
		})
		require.Equal(t, float64(0), allocs)
	})

	t.Run("conn without prefixSender path", func(t *testing.T) {
		fc := &fakeSendOnlyConn{}
		c := &connection{Connection: fc}
		const streamID = protocol.StreamID(256)
		d := c.newStreamDatagrammer(streamID)
		str := newStream(nil, c, d, nil)

		payload := []byte("send-only")
		for _, cid := range []byte{0x00, 0x42} {
			require.NoError(t, str.SendDatagramWithContextID(cid, payload))
			assertDecodedHTTPDatagram(t, fc.got, uint64(streamID/4), uint64(cid), payload)
		}
	})

	t.Run("fallback datagrammer path", func(t *testing.T) {
		var got []byte
		d := newDatagrammer(func(b []byte) error {
			got = append(got[:0], b...)
			return nil
		})
		str := newStream(nil, nil, d, nil)
		payload := []byte("fallback")

		require.NoError(t, str.SendDatagramWithContextID(0x07, payload))
		cid, n, err := quicvarint.Parse(got)
		require.NoError(t, err)
		require.Equal(t, uint64(0x07), cid)
		require.Equal(t, payload, got[n:])

		require.NoError(t, str.SendDatagramWithContextID(0x42, payload))
		cid, n, err = quicvarint.Parse(got)
		require.NoError(t, err)
		require.Equal(t, uint64(0x42), cid)
		require.Equal(t, 2, n)
		require.Equal(t, payload, got[n:])
	})

	t.Run("nil datagrams and stored sendErr", func(t *testing.T) {
		strNil := newStream(nil, nil, nil, nil)
		require.EqualError(t, strNil.SendDatagramWithContextID(0, []byte("x")), "http3: datagram support disabled")

		wantErr := errors.New("boom")
		d := newDatagrammer(func([]byte) error { return nil })
		d.SetSendError(wantErr)
		strErr := newStream(nil, nil, d, nil)
		require.ErrorIs(t, strErr.SendDatagramWithContextID(0, []byte("x")), wantErr)
	})
}

type appendPrefixConn struct {
	quic.Connection
	gotPrefix  []byte
	gotPayload []byte
}

func (a *appendPrefixConn) SendDatagramWithPrefix(prefix, payload []byte) error {
	mut := append(prefix, 0xaa) // attempts to overwrite spare capacity if uncapped
	_ = mut
	a.gotPrefix = append(a.gotPrefix[:0], prefix...)
	a.gotPayload = append(a.gotPayload[:0], payload...)
	return nil
}

func TestTryOpenRequestStreamLimit(t *testing.T) {
	t.Run("value StreamLimitReachedError maps to ErrNoMoreStreams", func(t *testing.T) {
		cc := &ClientConn{
			connection: connection{
				Connection: &fakeOpenStreamConn{openErr: quic.StreamLimitReachedError{}},
			},
		}
		s, err := cc.TryOpenRequestStream()
		require.True(t, s == nil, "expected untyped nil RequestStream on error")
		require.ErrorIs(t, err, ErrNoMoreStreams)
	})

	t.Run("real QUIC stream limit and closed connection", func(t *testing.T) {
		serverTLS := ConfigureTLSConfig(testdata.GetTLSConfig())
		ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS, &quic.Config{
			MaxIncomingStreams: 2,
			EnableDatagrams:    true,
		})
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		accepted := make(chan quic.Stream, 4)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			defer conn.CloseWithError(0, "")
			for {
				str, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				accepted <- str
			}
		}()
		defer func() {
			cancel()
			_ = ln.Close()
			wg.Wait()
		}()

		clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{NextProtoH3}}
		qconn, err := quic.DialAddr(ctx, ln.Addr().String(), clientTLS, &quic.Config{
			EnableDatagrams: true,
		})
		require.NoError(t, err)
		defer qconn.CloseWithError(0, "")

		tr := &Transport{EnableDatagrams: true}
		cc := tr.NewClientConn(qconn)

		s1, err := cc.TryOpenRequestStream()
		require.NoError(t, err)
		s2, err := cc.TryOpenRequestStream()
		require.NoError(t, err)

		// Limit of 2 reached: must return ErrNoMoreStreams and untyped nil interface.
		s3, err := cc.TryOpenRequestStream()
		require.True(t, s3 == nil, "expected untyped nil RequestStream on ErrNoMoreStreams")
		require.ErrorIs(t, err, ErrNoMoreStreams)

		// Close both streams on both sides so peer sends MAX_STREAMS.
		s1.CancelRead(0)
		require.NoError(t, s1.Close())
		s2.CancelRead(0)
		require.NoError(t, s2.Close())

		for i := 0; i < 2; i++ {
			select {
			case srvStr := <-accepted:
				srvStr.CancelRead(0)
				_ = srvStr.Close()
			case <-ctx.Done():
				t.Fatal("timed out waiting for server to accept stream")
			}
		}

		var (
			unexpectedMu  sync.Mutex
			unexpectedErr error
		)
		require.Eventually(t, func() bool {
			s, err := cc.TryOpenRequestStream()
			if err != nil {
				if !errors.Is(err, ErrNoMoreStreams) {
					unexpectedMu.Lock()
					unexpectedErr = err
					unexpectedMu.Unlock()
					return true
				}
				return false
			}
			s.CancelRead(0)
			_ = s.Close()
			return true
		}, 3*time.Second, 20*time.Millisecond)
		unexpectedMu.Lock()
		gotUnexpected := unexpectedErr
		unexpectedMu.Unlock()
		require.NoError(t, gotUnexpected, "unexpected error from TryOpenRequestStream")

		// Closed connection must return the close error (not ErrNoMoreStreams) with untyped nil interface.
		require.NoError(t, qconn.CloseWithError(0, "done"))
		sClosed, err := cc.TryOpenRequestStream()
		require.True(t, sClosed == nil, "expected untyped nil RequestStream on closed connection")
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrNoMoreStreams), "closed conn returned ErrNoMoreStreams: %v", err)

		sOpenClosed, err := cc.OpenRequestStream(ctx)
		require.True(t, sOpenClosed == nil, "expected untyped nil RequestStream from OpenRequestStream on closed connection")
		require.Error(t, err)
	})
}

func TestOpenRequestStreamNoDatagrams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			w.Header().Set("Server", "test-proxy")
			w.Header().Set("Trailer", "X-End")
			w.WriteHeader(http.StatusOK)
			str := w.(HTTPStreamer).HTTPStream()
			buf := make([]byte, 64)
			n, err := str.Read(buf)
			if n > 0 {
				_, _ = str.Write(buf[:n])
			}
			if err == nil || errors.Is(err, io.EOF) {
				_ = str.Close()
			}
			return
		}
		w.Header().Set("X-Mode", "normal")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	srv := &Server{
		Handler:         handler,
		TLSConfig:       ConfigureTLSConfig(testdata.GetTLSConfig()),
		EnableDatagrams: true,
		QUICConfig: &quic.Config{
			EnableDatagrams:        true,
			MaxIncomingStreams:     1,
			Allow0RTT:              true,
		},
	}
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", srv.TLSConfig, srv.QUICConfig)
	require.NoError(t, err)
	defer ln.Close()
	go func() { _ = srv.ServeListener(ln) }()
	defer srv.Close()

	tr := &Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{NextProtoH3}},
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	defer tr.Close()

	qconn, err := quic.DialAddr(ctx, ln.Addr().String(), tr.TLSClientConfig, tr.QUICConfig)
	require.NoError(t, err)
	cc := tr.NewClientConn(qconn)

	// OpenRequestStreamNoDatagrams must not register in c.streams or attach stateTrackingStream.
	s1, err := cc.OpenRequestStreamNoDatagrams(ctx)
	require.NoError(t, err)
	rs1 := s1.(*requestStream)
	require.Nil(t, rs1.datagrams)
	_, isTracked := rs1.stream.Stream.(*stateTrackingStream)
	require.False(t, isTracked)
	cc.connection.streamMx.Lock()
	streamCount := len(cc.connection.streams)
	cc.connection.streamMx.Unlock()
	require.Zero(t, streamCount)

	require.EqualError(t, s1.SendDatagram([]byte("x")), "http3: datagram support disabled")
	_, err = s1.ReceiveDatagram(ctx)
	require.EqualError(t, err, "http3: datagram support disabled")

	// Stream limit returns ErrNoMoreStreams with untyped nil interface.
	sLimit, err := cc.TryOpenRequestStreamNoDatagrams()
	require.True(t, sLimit == nil)
	require.ErrorIs(t, err, ErrNoMoreStreams)

	// SendConnectRequest + ReadConnectStatus + bidirectional DATA round-trip.
	require.NoError(t, rs1.SendConnectRequest("example.com:443", http.Header{"Proxy-Authorization": {"Basic abc"}}))
	require.Error(t, rs1.SendConnectRequest("example.com:443", nil))
	code, status, err := rs1.ReadConnectStatus()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "200 OK", status)
	_, err = rs1.Write([]byte("ping"))
	require.NoError(t, err)
	require.NoError(t, rs1.Close())
	got, err := io.ReadAll(rs1)
	require.NoError(t, err)
	require.Equal(t, "ping", string(got))

	// Lazy http.Response allocation on ReadResponse still works on a NoDatagrams stream.
	var s2 RequestStream
	require.Eventually(t, func() bool {
		var oerr error
		s2, oerr = cc.TryOpenRequestStreamNoDatagrams()
		return oerr == nil
	}, 3*time.Second, 20*time.Millisecond)
	req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	require.NoError(t, err)
	require.NoError(t, s2.SendRequestHeader(req))
	rsp, err := s2.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, rsp.StatusCode)
	require.Equal(t, "normal", rsp.Header.Get("X-Mode"))
	body, err := io.ReadAll(rsp.Body)
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	_ = rsp.Body.Close()

	// Closed connection returns untyped nil and close error (not ErrNoMoreStreams).
	require.NoError(t, qconn.CloseWithError(0, "done"))
	sClosed, err := cc.TryOpenRequestStreamNoDatagrams()
	require.True(t, sClosed == nil)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrNoMoreStreams))

	sOpenClosed, err := cc.OpenRequestStreamNoDatagrams(ctx)
	require.True(t, sOpenClosed == nil)
	require.Error(t, err)
}

func TestSendConnectRequestAndReadConnectStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var hdrMu sync.Mutex
	var gotMethod, gotAuth, gotProxyAuth, gotUA string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdrMu.Lock()
		gotMethod = r.Method
		gotAuth = r.Host
		gotProxyAuth = r.Header.Get("Proxy-Authorization")
		gotUA = r.Header.Get("User-Agent")
		hdrMu.Unlock()
		switch r.Host {
		case "reject.test:443":
			w.Header().Set("Server", "test")
			w.WriteHeader(http.StatusForbidden)
		case "earlyhints.test:443":
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Set("Server", "test")
			w.WriteHeader(http.StatusOK)
		case "too-many-1xx.test:443":
			for range 6 {
				w.WriteHeader(http.StatusContinue)
			}
			w.WriteHeader(http.StatusOK)
		case "trailer.test:443":
			w.Header().Set("Server", "test")
			w.WriteHeader(http.StatusOK)
			str := w.(HTTPStreamer).HTTPStream()
			uw := str.(interface{ writeUnframed([]byte) (int, error) })
			_, _ = uw.writeUnframed((&dataFrame{Length: 0}).Append(nil))
			_, _ = str.Write([]byte("hello"))
			// Append a valid trailing HEADERS frame.
			pb := getHeaderEncoderBuf()
			pb.enc.WriteField(qpack.HeaderField{Name: "x-end", Value: "1"})
			tb := (&headersFrame{Length: uint64(pb.headerBuf.Len())}).Append(pb.outBuf[:0])
			tb = append(tb, pb.headerBuf.Bytes()...)
			_, _ = uw.writeUnframed(tb)
			putHeaderEncoderBuf(pb)
			_ = str.Close()
		default:
			w.Header().Set("Server", "test")
			w.WriteHeader(http.StatusOK)
		}
	})

	srv := &Server{
		Handler:         handler,
		TLSConfig:       ConfigureTLSConfig(testdata.GetTLSConfig()),
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", srv.TLSConfig, srv.QUICConfig)
	require.NoError(t, err)
	defer ln.Close()
	go func() { _ = srv.ServeListener(ln) }()
	defer srv.Close()

	tr := &Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{NextProtoH3}},
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	defer tr.Close()

	qconn, err := quic.DialAddr(ctx, ln.Addr().String(), tr.TLSClientConfig, tr.QUICConfig)
	require.NoError(t, err)
	cc := tr.NewClientConn(qconn)

	// Empty and invalid host headers rejected before sending.
	sBad, err := cc.OpenRequestStreamNoDatagrams(ctx)
	require.NoError(t, err)
	require.Error(t, sBad.(*requestStream).SendConnectRequest("", nil))
	require.Error(t, sBad.(*requestStream).SendConnectRequest("bad host\r\n:443", nil))
	sBad.CancelRead(0)
	sBad.CancelWrite(0)

	// Non-2xx CONNECT rejection.
	sRej, err := cc.OpenRequestStreamNoDatagrams(ctx)
	require.NoError(t, err)
	rsRej := sRej.(*requestStream)
	require.NoError(t, rsRej.SendConnectRequest("reject.test:443", http.Header{"Proxy-Authorization": {"Basic dXNlcjpwYXNz"}}))
	code, status, err := rsRej.ReadConnectStatus()
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, code)
	require.Equal(t, "403 Forbidden", status)
	hdrMu.Lock()
	require.Equal(t, http.MethodConnect, gotMethod)
	require.Equal(t, "reject.test:443", gotAuth)
	require.Equal(t, "Basic dXNlcjpwYXNz", gotProxyAuth)
	require.Equal(t, defaultUserAgent, gotUA)
	hdrMu.Unlock()
	sRej.CancelRead(0)
	sRej.CancelWrite(0)

	// 200 CONNECT with empty DATA frame + data + trailing HEADERS frame consumed cleanly.
	sTr, err := cc.OpenRequestStreamNoDatagrams(ctx)
	require.NoError(t, err)
	rsTr := sTr.(*requestStream)
	require.NoError(t, rsTr.SendConnectRequest("trailer.test:443", nil))
	code, status, err = rsTr.ReadConnectStatus()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "200 OK", status)
	got, err := io.ReadAll(rsTr)
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
	_ = rsTr.Close()

	// Non-terminal 1xx informational response is skipped before returning 200 OK.
	s1xx, err := cc.OpenRequestStreamNoDatagrams(ctx)
	require.NoError(t, err)
	rs1xx := s1xx.(*requestStream)
	require.NoError(t, rs1xx.SendConnectRequest("earlyhints.test:443", nil))
	code, status, err = rs1xx.ReadConnectStatus()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "200 OK", status)
	s1xx.CancelRead(0)
	s1xx.CancelWrite(0)

	// More than 5 consecutive 1xx responses fail with the same error as ClientConn.doRequest.
	sTooMany, err := cc.OpenRequestStreamNoDatagrams(ctx)
	require.NoError(t, err)
	rsTooMany := sTooMany.(*requestStream)
	require.NoError(t, rsTooMany.SendConnectRequest("too-many-1xx.test:443", nil))
	_, _, err = rsTooMany.ReadConnectStatus()
	require.EqualError(t, err, "http: too many 1xx informational responses")
}

func TestFrameParseErrorFormatAndUnwrap(t *testing.T) {
	inner := &quic.StreamError{StreamID: 4, ErrorCode: 0x10}
	err := &frameParseError{err: inner}
	require.Equal(t, "http3: parsing frame failed: "+inner.Error(), err.Error())
	require.ErrorIs(t, err, inner)
	var se *quic.StreamError
	require.True(t, errors.As(err, &se))
	require.Equal(t, protocol.StreamID(4), se.StreamID)
}

func BenchmarkConnectStreamOpenSendRead(b *testing.B) {
	ctx := context.Background()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "masque-bench")
		w.Header().Set("Date", "Sat, 02 Jan 2027 15:00:00 GMT")
		w.WriteHeader(http.StatusOK)
	})
	srv := &Server{
		Handler:         handler,
		TLSConfig:       ConfigureTLSConfig(testdata.GetTLSConfig()),
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true, MaxIncomingStreams: 1024},
	}
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", srv.TLSConfig, srv.QUICConfig)
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.ServeListener(ln) }()
	defer srv.Close()

	tr := &Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{NextProtoH3}},
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	defer tr.Close()

	qconn, err := quic.DialAddr(ctx, ln.Addr().String(), tr.TLSClientConfig, tr.QUICConfig)
	if err != nil {
		b.Fatal(err)
	}
	cc := tr.NewClientConn(qconn)
	hdr := http.Header{"Proxy-Authorization": {"Basic dXNlcjpwYXNz"}}

	b.Run("Legacy", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			s, err := cc.TryOpenRequestStream()
			if err != nil {
				b.Fatal(err)
			}
			req := &http.Request{
				Method: http.MethodConnect,
				Host:   "example.com:443",
				Header: hdr,
			}
			if err := s.SendRequestHeader(req); err != nil {
				b.Fatal(err)
			}
			if _, err := s.ReadResponse(); err != nil {
				b.Fatal(err)
			}
			s.CancelRead(0)
			s.CancelWrite(0)
		}
	})

	b.Run("NoDatagramsFastPath", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			s, err := cc.TryOpenRequestStreamNoDatagrams()
			if err != nil {
				b.Fatal(err)
			}
			rs := s.(*requestStream)
			if err := rs.SendConnectRequest("example.com:443", hdr); err != nil {
				b.Fatal(err)
			}
			if _, _, err := rs.ReadConnectStatus(); err != nil {
				b.Fatal(err)
			}
			s.CancelRead(0)
			s.CancelWrite(0)
		}
	})
}
