package http3

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/testdata"
	"github.com/daeuniverse/quic-go/quicvarint"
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
