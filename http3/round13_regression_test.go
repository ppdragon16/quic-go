package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	mockquic "github.com/daeuniverse/quic-go/internal/mocks/quic"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/quic-go/qpack"
	tls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestRequestWriterDefaultsEmptyMethodToGET(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	str := mockquic.NewMockStream(mockCtrl)
	var buf bytes.Buffer
	str.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
		return buf.Write(p)
	}).AnyTimes()

	rw := newRequestWriter()
	u, err := url.Parse("https://example.com/hello")
	require.NoError(t, err)
	req := &http.Request{URL: u, Header: http.Header{}}
	require.NoError(t, rw.WriteRequestHeader(str, req, false))

	fp := frameParser{r: &buf}
	f, err := fp.ParseNext()
	require.NoError(t, err)
	hf, ok := f.(*headersFrame)
	require.True(t, ok)
	payload := make([]byte, hf.Length)
	_, err = io.ReadFull(&buf, payload)
	require.NoError(t, err)
	fields, err := decodeFull(qpack.NewDecoder(), payload)
	require.NoError(t, err)
	var method string
	for _, field := range fields {
		if field.Name == ":method" {
			method = field.Value
		}
	}
	require.Equal(t, http.MethodGet, method)
}

func TestResponseWriterWriteDoesNotInflateNumWrittenOnError(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	str := mockquic.NewMockStream(mockCtrl)
	str.EXPECT().StreamID().Return(protocol.StreamID(0)).AnyTimes()

	rw := newResponseWriter(&stream{Stream: str}, nil, false, nil)
	rw.Header().Set("Content-Length", "5")
	rw.WriteHeader(http.StatusOK)

	// Attempting to exceed Content-Length must NOT inflate numWritten.
	n, err := rw.Write([]byte("123456"))
	require.Equal(t, 0, n)
	require.ErrorIs(t, err, http.ErrContentLength)
	require.Equal(t, int64(0), rw.numWritten)

	// A subsequent valid write within Content-Length must succeed.
	n, err = rw.Write([]byte("12345"))
	require.NoError(t, err)
	require.Equal(t, 5, n)
	require.Equal(t, int64(5), rw.numWritten)
}

func TestReceiveDatagramsConnectionCloseWakesStreamReceivers(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	qconn := mockquic.NewMockEarlyConnection(mockCtrl)
	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().StreamID().Return(protocol.StreamID(0)).AnyTimes()
	qstr.EXPECT().Context().Return(context.Background()).AnyTimes()

	connErr := errors.New("quic connection closed")
	unblock := make(chan struct{})
	qconn.EXPECT().OpenStreamSync(gomock.Any()).Return(qstr, nil)
	qconn.EXPECT().ReceiveDatagram(gomock.Any()).DoAndReturn(func(context.Context) ([]byte, error) {
		<-unblock
		return nil, connErr
	})

	h3conn := newConnection(context.Background(), qconn, true, protocol.PerspectiveClient, nil, 0)
	reqStr, err := h3conn.openRequestStream(context.Background(), newRequestWriter(), nil, true, 1024)
	require.NoError(t, err)

	go func() { _ = h3conn.receiveDatagrams() }()

	recvErr := make(chan error, 1)
	go func() {
		_, err := reqStr.ReceiveDatagram(context.Background())
		recvErr <- err
	}()

	time.Sleep(15 * time.Millisecond)
	close(unblock)

	select {
	case err := <-recvErr:
		require.ErrorIs(t, err, connErr)
	case <-time.After(time.Second):
		t.Fatal("ReceiveDatagram hung after underlying QUIC connection closed")
	}
}

type trackingReadCloser struct {
	io.Reader
	closes atomic.Int32
}

func (r *trackingReadCloser) Close() error {
	r.closes.Add(1)
	return nil
}

func TestTransportRetryClosesOriginalRequestBody(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	hsDone := make(chan struct{})
	close(hsDone)
	conn1Ctx, cancel1 := context.WithCancel(context.Background())
	conn1 := mockquic.NewMockEarlyConnection(mockCtrl)
	conn1.EXPECT().Context().Return(conn1Ctx).AnyTimes()
	conn1.EXPECT().HandshakeComplete().Return(hsDone).AnyTimes()
	conn2 := mockquic.NewMockEarlyConnection(mockCtrl)
	conn2.EXPECT().Context().Return(context.Background()).AnyTimes()
	conn2.EXPECT().HandshakeComplete().Return(hsDone).AnyTimes()

	var dials atomic.Int32
	tr := &Transport{
		Dial: func(context.Context, string, *tls.Config, *quic.Config) (quic.EarlyConnection, error) {
			if dials.Add(1) == 1 {
				return conn1, nil
			}
			return conn2, nil
		},
		newClientConn: func(c quic.EarlyConnection) clientConn {
			cl := NewMockClientConn(mockCtrl)
			if c == conn1 {
				// First call succeeds to mark conn1 cached/reused; second fails with timeout after conn1 closes.
				cl.EXPECT().RoundTrip(gomock.Any()).Return(&http.Response{StatusCode: 200, Body: http.NoBody}, nil)
				cl.EXPECT().RoundTrip(gomock.Any()).DoAndReturn(func(*http.Request) (*http.Response, error) {
					cancel1()
					return nil, &quic.IdleTimeoutError{}
				})
			} else {
				cl.EXPECT().RoundTrip(gomock.Any()).Return(&http.Response{StatusCode: 200, Body: http.NoBody}, nil)
			}
			return cl
		},
	}

	// Prime the cached connection.
	primeReq := mustNewRequest(http.MethodGet, "https://retry-body.example.com", nil)
	rsp, err := tr.RoundTrip(primeReq)
	require.NoError(t, err)
	_ = rsp.Body.Close()

	// Send idempotent request with a trackable Body + GetBody.
	origBody := &trackingReadCloser{Reader: bytes.NewReader([]byte("abc"))}
	req := mustNewRequest(http.MethodGet, "https://retry-body.example.com", origBody)
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader([]byte("abc"))), nil
	}
	rsp, err = tr.RoundTrip(req)
	require.NoError(t, err)
	_ = rsp.Body.Close()

	require.Equal(t, int32(1), origBody.closes.Load(), "original req.Body must be closed exactly once on retry")
}

func TestTransportCloseIdleConnectionsPreservesOpenResponseBody(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	hsDone := make(chan struct{})
	close(hsDone)

	// Encode minimal 200 OK response HEADERS frame.
	var qpackBuf bytes.Buffer
	enc := qpack.NewEncoder(&qpackBuf)
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":status", Value: "200"}))
	var respWire bytes.Buffer
	respWire.Write((&headersFrame{Length: uint64(qpackBuf.Len())}).Append(nil))
	respWire.Write(qpackBuf.Bytes())

	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().StreamID().Return(protocol.StreamID(0)).AnyTimes()
	qstr.EXPECT().Context().Return(context.Background()).AnyTimes()
	qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) { return len(p), nil }).AnyTimes()
	qstr.EXPECT().Close().Return(nil).AnyTimes()
	qstr.EXPECT().CancelRead(gomock.Any()).AnyTimes()
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
		return respWire.Read(p)
	}).AnyTimes()

	ctrlStr := mockquic.NewMockStream(mockCtrl)
	ctrlStr.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) { return len(p), nil }).AnyTimes()

	qconn := mockquic.NewMockEarlyConnection(mockCtrl)
	qconn.EXPECT().Context().Return(context.Background()).AnyTimes()
	qconn.EXPECT().HandshakeComplete().Return(hsDone).AnyTimes()
	qconn.EXPECT().ConnectionState().Return(quic.ConnectionState{}).AnyTimes()
	qconn.EXPECT().OpenUniStream().Return(ctrlStr, nil).AnyTimes()
	qconn.EXPECT().AcceptUniStream(gomock.Any()).DoAndReturn(func(context.Context) (quic.ReceiveStream, error) {
		return nil, errors.New("stop")
	}).AnyTimes()
	qconn.EXPECT().OpenStreamSync(gomock.Any()).Return(qstr, nil)

	var closed atomic.Bool
	qconn.EXPECT().CloseWithError(gomock.Any(), gomock.Any()).DoAndReturn(func(quic.ApplicationErrorCode, string) error {
		closed.Store(true)
		return nil
	})

	tr := &Transport{
		Dial: func(context.Context, string, *tls.Config, *quic.Config) (quic.EarlyConnection, error) {
			return qconn, nil
		},
	}

	req := mustNewRequest(http.MethodGet, "https://streaming.example.com", nil)
	rsp, err := tr.RoundTrip(req)
	require.NoError(t, err)

	// While rsp.Body is still open, CloseIdleConnections must NOT close the QUIC connection.
	tr.CloseIdleConnections()
	require.False(t, closed.Load(), "CloseIdleConnections killed connection while Response.Body was open")

	// Once rsp.Body is closed, the connection becomes idle and CloseIdleConnections closes it.
	require.NoError(t, rsp.Body.Close())
	tr.CloseIdleConnections()
	require.True(t, closed.Load(), "CloseIdleConnections should close connection once Response.Body is closed")
}

type round13ErrorSetter struct {
	recvErr atomic.Pointer[error]
}

func (s *round13ErrorSetter) SetSendError(error) {}
func (s *round13ErrorSetter) SetReceiveError(err error) {
	s.recvErr.Store(&err)
}

func TestStateTrackingStreamReadByteNonByteReaderDefersEOF(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().StreamID().Return(protocol.StreamID(0)).AnyTimes()
	qstr.EXPECT().Context().Return(context.Background()).AnyTimes()

	calls := 0
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
		calls++
		switch calls {
		case 1:
			return 0, nil // allowed by io.Reader contract
		case 2:
			p[0] = 0x7f
			return 1, io.EOF
		default:
			return 0, io.EOF
		}
	}).Times(3)

	setter := &round13ErrorSetter{}
	sts := newStateTrackingStream(qstr, nil, setter)

	b, err := sts.ReadByte()
	require.NoError(t, err)
	require.Equal(t, byte(0x7f), b)
	require.Nil(t, setter.recvErr.Load(), "closeReceive called before caller observed EOF")

	_, err = sts.ReadByte()
	require.ErrorIs(t, err, io.EOF)
	gotErr := setter.recvErr.Load()
	require.NotNil(t, gotErr)
	require.ErrorIs(t, *gotErr, io.EOF)
}
