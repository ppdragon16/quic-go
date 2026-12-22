package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	mockquic "github.com/daeuniverse/quic-go/internal/mocks/quic"
	"github.com/daeuniverse/quic-go/internal/qerr"
	"github.com/quic-go/qpack"
	tls "github.com/refraction-networking/utls"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestResponseWriterPartialWriteSetsWriteBroken(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(mockCtrl)
	str := newStream(qstr, nil, nil, func(io.Reader, uint64) error { return nil })
	rw := newResponseWriter(str, nil, false, nil)

	writeErr := errors.New("partial stream failure")
	// Simulate writing 5 bytes of the coalesced HEADERS+DATA buffer before failing.
	qstr.EXPECT().Write(gomock.Any()).Return(5, writeErr).Times(1)

	rw.WriteHeader(http.StatusOK)
	_, err := rw.Write(bytes.Repeat([]byte("a"), maxSmallResponseSize))
	require.Error(t, err)

	// Subsequent Flush / Write / flushTrailers must NOT call qstr.Write again and
	// corrupt the HTTP/3 framing.
	require.Error(t, rw.FlushError())
	_, err = rw.Write([]byte("more"))
	require.Error(t, err)
	rw.Header().Set("Trailer", "X-Test")
	rw.Header().Set("X-Test", "val")
	rw.flushTrailers()
}

type round12EarlyListener struct {
	acceptStarted chan struct{}
	closed        atomic.Int32
}

func (l *round12EarlyListener) Accept(ctx context.Context) (quic.EarlyConnection, error) {
	close(l.acceptStarted)
	<-ctx.Done()
	return nil, ctx.Err()
}

func (l *round12EarlyListener) Close() error {
	l.closed.Add(1)
	return nil
}

func (l *round12EarlyListener) Addr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}

func TestServerShutdownClosesListener(t *testing.T) {
	ln := &round12EarlyListener{acceptStarted: make(chan struct{})}

	s := &Server{}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- s.ServeListener(ln)
	}()
	<-ln.acceptStarted

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, s.Shutdown(ctx))
	require.ErrorIs(t, <-serveDone, http.ErrServerClosed)
	require.Equal(t, int32(1), ln.closed.Load(), "Shutdown must close registered listeners")
}

func TestServerDecreaseConnCountRaceSafe(t *testing.T) {
	s := &Server{}
	s.mutex.Lock()
	s.init()
	s.mutex.Unlock()

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				s.mutex.Lock()
				if s.closed {
					s.mutex.Unlock()
					return
				}
				s.connCount.Add(1)
				s.mutex.Unlock()
				s.decreaseConnCount()
			}
		}()
	}
	time.Sleep(time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, s.Shutdown(ctx))
	wg.Wait()
	require.Zero(t, s.connCount.Load())
}

func TestTransportDoesNotRetryNonReplayableBodyOnTimeout(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	cl := NewMockClientConn(mockCtrl)
	conn := mockquic.NewMockEarlyConnection(mockCtrl)
	handshakeChan := make(chan struct{})
	close(handshakeChan)
	conn.EXPECT().HandshakeComplete().Return(handshakeChan).AnyTimes()

	var dialCount int
	tr := &Transport{
		Dial: func(context.Context, string, *tls.Config, *quic.Config) (quic.EarlyConnection, error) {
			dialCount++
			return conn, nil
		},
		newClientConn: func(quic.EarlyConnection) clientConn { return cl },
	}

	req1 := mustNewRequest("GET", "https://quic-go.net/init", nil)
	cl.EXPECT().RoundTrip(req1).Return(&http.Response{Request: req1}, nil)
	_, err := tr.RoundTrip(req1)
	require.NoError(t, err)
	require.Equal(t, 1, dialCount)

	closedCtx, cancel := context.WithCancel(context.Background())
	cancel()
	conn.EXPECT().Context().Return(closedCtx).AnyTimes()

	// Non-replayable POST body (GetBody == nil) must NOT be retried.
	pr, pw := io.Pipe()
	defer pw.Close()
	reqPost, err := http.NewRequest(http.MethodPost, "https://quic-go.net/upload", pr)
	require.NoError(t, err)
	require.Nil(t, reqPost.GetBody)

	timeoutErr := &qerr.IdleTimeoutError{}
	cl.EXPECT().RoundTrip(reqPost).Return(nil, timeoutErr).Times(1)
	_, err = tr.RoundTrip(reqPost)
	require.ErrorIs(t, err, timeoutErr)
	require.Equal(t, 1, dialCount)

	// Bodyless non-idempotent POST without Idempotency-Key must also NOT be retried.
	reqPostNoBody := mustNewRequest(http.MethodPost, "https://quic-go.net/charge", nil)
	_, ok := prepareRetryRequest(reqPostNoBody)
	require.False(t, ok)

	// Bodyless POST WITH Idempotency-Key is safe to retry.
	reqPostIdem := mustNewRequest(http.MethodPost, "https://quic-go.net/charge", nil)
	reqPostIdem.Header.Set("Idempotency-Key", "abc-123")
	retryReq, ok := prepareRetryRequest(reqPostIdem)
	require.True(t, ok)
	require.Equal(t, reqPostIdem, retryReq)
}

func TestParseHeadersRejectsEmptyContentLength(t *testing.T) {
	fields := []qpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.com"},
		{Name: ":path", Value: "/"},
		{Name: "content-length", Value: ""},
	}
	_, err := parseHeaders(fields, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid content length")
}

func TestRequestFromHeadersInvalidURIErrorMessage(t *testing.T) {
	fields := []qpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.com"},
		{Name: ":path", Value: "http://[::1]:badport"},
	}
	_, err := requestFromHeaders(fields)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid request URI")
}
