package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	mockquic "github.com/daeuniverse/quic-go/internal/mocks/quic"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/quicvarint"
	"github.com/quic-go/qpack"
	tls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestIdleTimerStaleGenerationDoesNotCloseActiveConn(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	qconn := mockquic.NewMockEarlyConnection(mockCtrl)
	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().StreamID().Return(protocol.StreamID(0)).AnyTimes()
	qstr.EXPECT().Context().Return(context.Background()).AnyTimes()
	qconn.EXPECT().AcceptStream(gomock.Any()).Return(qstr, nil)

	c := newConnection(context.Background(), qconn, false, protocol.PerspectiveServer, nil, time.Hour)
	defer c.stopIdleTimer()
	staleGen := c.idleTimerGen

	// Accept a stream, advancing idleTimerGen and making the connection active.
	_, _, err := c.acceptStream(context.Background())
	require.NoError(t, err)

	// A stale timer callback dispatched before Stop() must not close the connection.
	c.onIdleTimer(staleGen)

	// Even after clearing the stream and re-arming with a new generation, the old
	// stale generation must still be ignored.
	c.clearStream(0)
	c.onIdleTimer(staleGen)
}

type panicAfterEOFReader struct {
	data    []byte
	eofSeen bool
}

func (r *panicAfterEOFReader) Read(p []byte) (int, error) {
	if r.eofSeen {
		panic("Read called again after io.EOF")
	}
	if len(r.data) == 0 {
		r.eofSeen = true
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func (r *panicAfterEOFReader) Close() error { return nil }

type infiniteReader struct {
	reads atomic.Int64
}

func (r *infiniteReader) Read(p []byte) (int, error) {
	r.reads.Add(1)
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

func (r *infiniteReader) Close() error { return nil }

type exactEOFReader struct {
	data    []byte
	eofSeen bool
}

func (r *exactEOFReader) Read(p []byte) (int, error) {
	if r.eofSeen {
		panic("Read called again after io.EOF")
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		r.eofSeen = true
		return n, io.EOF
	}
	return n, nil
}

func (r *exactEOFReader) Close() error { return nil }

func TestSendRequestBodyShortBodyDoesNotReadAfterEOFAndOverlongIsBounded(t *testing.T) {
	mockCtrl := gomock.NewController(t)

	t.Run("exact body returning data and EOF together", func(t *testing.T) {
		qstr := mockquic.NewMockStream(mockCtrl)
		qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) { return len(p), nil }).AnyTimes()

		cc := &ClientConn{}
		hstr := &stream{Stream: qstr}
		err := cc.sendRequestBody(hstr, &exactEOFReader{data: []byte("hello")}, 5)
		require.NoError(t, err)
	})

	t.Run("short body", func(t *testing.T) {
		qstr := mockquic.NewMockStream(mockCtrl)
		qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) { return len(p), nil }).AnyTimes()
		qstr.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))

		cc := &ClientConn{}
		hstr := &stream{Stream: qstr}
		err := cc.sendRequestBody(hstr, &panicAfterEOFReader{data: []byte("abc")}, 10)
		require.Error(t, err)
		require.Contains(t, err.Error(), "ContentLength=10")
	})

	t.Run("unbounded overlong body", func(t *testing.T) {
		qstr := mockquic.NewMockStream(mockCtrl)
		qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) { return len(p), nil }).AnyTimes()
		qstr.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))

		cc := &ClientConn{}
		hstr := &stream{Stream: qstr}
		inf := &infiniteReader{}
		err := cc.sendRequestBody(hstr, inf, 5)
		require.Error(t, err)
		require.Contains(t, err.Error(), "ContentLength=5")
		require.LessOrEqual(t, inf.reads.Load(), int64(3))
	})
}

func TestReadResponse2xxConnectIgnoresContentLength(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	var qpackBuf bytes.Buffer
	enc := qpack.NewEncoder(&qpackBuf)
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":status", Value: "200"}))
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: "content-length", Value: "0"}))

	var wireData bytes.Buffer
	wireData.Write((&headersFrame{Length: uint64(qpackBuf.Len())}).Append(nil))
	wireData.Write(qpackBuf.Bytes())
	wireData.Write((&dataFrame{Length: 5}).Append(nil))
	wireData.WriteString("hello")

	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(func(p []byte) (int, error) { return wireData.Read(p) }).AnyTimes()

	qconn := mockquic.NewMockEarlyConnection(mockCtrl)
	qconn.EXPECT().ConnectionState().Return(quic.ConnectionState{}).AnyTimes()
	h3c := newConnection(context.Background(), qconn, false, protocol.PerspectiveClient, nil, 0)
	rs := newRequestStream(newStream(qstr, h3c, nil, nil), nil, nil, h3c.decoder, true, 4096, &http.Response{}, nil)
	rs.isConnect = true

	res, err := rs.ReadResponse()
	require.NoError(t, err)
	got, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
}

func TestParseSettingsRejectsReservedHTTP2AndUsesSettingsError(t *testing.T) {
	for _, id := range []uint64{0x02, 0x03, 0x04, 0x05} {
		settings := quicvarint.Append(nil, id)
		settings = quicvarint.Append(settings, 1)
		data := quicvarint.Append(nil, 4)
		data = quicvarint.Append(data, uint64(len(settings)))
		data = append(data, settings...)

		fp := frameParser{r: bytes.NewReader(data)}
		_, err := fp.ParseNext()
		require.Error(t, err)
		var se settingsError
		require.ErrorAs(t, err, &se)
	}

	mockCtrl := gomock.NewController(t)
	qconn := mockquic.NewMockEarlyConnection(mockCtrl)
	conn := newConnection(context.Background(), qconn, false, protocol.PerspectiveServer, nil, 0)

	settings := quicvarint.Append(nil, 0x02)
	settings = quicvarint.Append(settings, 0)
	b := quicvarint.Append(nil, streamTypeControlStream)
	b = quicvarint.Append(b, 4)
	b = quicvarint.Append(b, uint64(len(settings)))
	b = append(b, settings...)

	r := bytes.NewReader(b)
	ctrlStr := mockquic.NewMockStream(mockCtrl)
	ctrlStr.EXPECT().Read(gomock.Any()).DoAndReturn(r.Read).AnyTimes()
	qconn.EXPECT().AcceptUniStream(gomock.Any()).Return(ctrlStr, nil)
	qconn.EXPECT().AcceptUniStream(gomock.Any()).Return(nil, errors.New("done"))
	closed := make(chan struct{})
	qconn.EXPECT().CloseWithError(quic.ApplicationErrorCode(ErrCodeSettingsError), gomock.Any()).DoAndReturn(
		func(quic.ApplicationErrorCode, string) error {
			close(closed)
			return nil
		},
	)

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn.handleUnidirectionalStreams(nil)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("expected CloseWithError(ErrCodeSettingsError)")
	}
	<-done
}

func TestServerCancelsWriteOnShortContentLengthResponse(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	qconn := mockquic.NewMockEarlyConnection(mockCtrl)
	qconn.EXPECT().Context().Return(context.Background()).AnyTimes()
	qconn.EXPECT().ConnectionState().Return(quic.ConnectionState{}).AnyTimes()
	qconn.EXPECT().RemoteAddr().Return(nil).AnyTimes()

	var qpackBuf bytes.Buffer
	enc := qpack.NewEncoder(&qpackBuf)
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":method", Value: "GET"}))
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":scheme", Value: "https"}))
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":authority", Value: "example.com"}))
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":path", Value: "/"}))
	var reqWire bytes.Buffer
	reqWire.Write((&headersFrame{Length: uint64(qpackBuf.Len())}).Append(nil))
	reqWire.Write(qpackBuf.Bytes())

	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().Context().Return(context.Background()).AnyTimes()
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(func(p []byte) (int, error) { return reqWire.Read(p) }).AnyTimes()
	qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) { return len(p), nil }).AnyTimes()
	qstr.EXPECT().CancelRead(quic.StreamErrorCode(ErrCodeNoError))
	qstr.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeInternalError))

	srv := &Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("short"))
		}),
	}
	hconn := newConnection(context.Background(), qconn, false, protocol.PerspectiveServer, nil, 0)
	srv.handleRequest(hconn, qstr, nil, hconn.decoder)
}

func TestTransportSharedDialSurvivesFirstRequestCancel(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	conn := mockquic.NewMockEarlyConnection(mockCtrl)
	hsDone := make(chan struct{})
	close(hsDone)
	conn.EXPECT().HandshakeComplete().Return(hsDone).AnyTimes()

	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	var dialCanceled atomic.Bool
	var dialCount atomic.Int32

	tr := &Transport{
		Dial: func(ctx context.Context, _ string, _ *tls.Config, _ *quic.Config) (quic.EarlyConnection, error) {
			dialCount.Add(1)
			close(dialStarted)
			select {
			case <-ctx.Done():
				dialCanceled.Store(true)
				return nil, ctx.Err()
			case <-releaseDial:
				return conn, nil
			}
		},
		newClientConn: func(quic.EarlyConnection) clientConn {
			cl := NewMockClientConn(mockCtrl)
			cl.EXPECT().RoundTrip(gomock.Any()).Return(&http.Response{StatusCode: http.StatusOK}, nil)
			return cl
		},
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	req1 := mustNewRequest(http.MethodGet, "https://shared-dial.example.com/1", nil).WithContext(ctx1)
	req2 := mustNewRequest(http.MethodGet, "https://shared-dial.example.com/2", nil)

	var wg sync.WaitGroup
	err1Ch := make(chan error, 1)
	err2Ch := make(chan error, 1)

	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := tr.RoundTrip(req1)
		err1Ch <- err
	}()
	<-dialStarted

	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := tr.RoundTrip(req2)
		err2Ch <- err
	}()

	// Wait until req2 has incremented useCount on the shared in-flight dial.
	require.Eventually(t, func() bool {
		tr.mutex.Lock()
		defer tr.mutex.Unlock()
		cl := tr.clients["shared-dial.example.com:443"]
		return cl != nil && cl.useCount.Load() == 2
	}, time.Second, time.Millisecond)

	// Cancel req1 while req2 is still waiting: req1 returns Canceled, dial survives for req2.
	cancel1()
	require.ErrorIs(t, <-err1Ch, context.Canceled)
	require.False(t, dialCanceled.Load())

	close(releaseDial)
	require.NoError(t, <-err2Ch)
	require.Equal(t, int32(1), dialCount.Load())
	wg.Wait()
}

func TestTransportClosesDialedConnWhenEvictedDuringDial(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	conn := mockquic.NewMockEarlyConnection(mockCtrl)
	closed := make(chan struct{})
	conn.EXPECT().CloseWithError(quic.ApplicationErrorCode(0), "").DoAndReturn(func(quic.ApplicationErrorCode, string) error {
		close(closed)
		return nil
	})

	dialStarted := make(chan struct{})
	finishDial := make(chan struct{})
	tr := &Transport{
		Dial: func(ctx context.Context, _ string, _ *tls.Config, _ *quic.Config) (quic.EarlyConnection, error) {
			close(dialStarted)
			// Simulate dial finishing right after ctx was canceled (e.g. QUIC
			// handshake completed just before cancel took effect).
			<-finishDial
			return conn, nil
		},
		newClientConn: func(quic.EarlyConnection) clientConn {
			return NewMockClientConn(mockCtrl)
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	req := mustNewRequest(http.MethodGet, "https://evict-race.example.com/", nil).WithContext(ctx)

	errCh := make(chan error, 1)
	go func() {
		_, err := tr.RoundTrip(req)
		errCh <- err
	}()
	<-dialStarted

	// Cancel the sole waiter so releaseUseCount evicts the in-flight entry.
	cancel()
	require.ErrorIs(t, <-errCh, context.Canceled)

	// Now let dial return a non-nil conn: the dial goroutine must detect eviction
	// and close the conn instead of leaking it.
	close(finishDial)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("evicted dialed connection was leaked instead of closed")
	}
}
