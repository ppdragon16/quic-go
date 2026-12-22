package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/daeuniverse/quic-go"
	mockquic "github.com/daeuniverse/quic-go/internal/mocks/quic"
	"github.com/quic-go/qpack"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type acceptCancelListener struct {
	acceptFn func(ctx context.Context) (quic.EarlyConnection, error)
}

func (l *acceptCancelListener) Accept(ctx context.Context) (quic.EarlyConnection, error) {
	return l.acceptFn(ctx)
}

func (l *acceptCancelListener) Addr() net.Addr { return nil }
func (l *acceptCancelListener) Close() error   { return nil }

func TestServerServeListenerClosesConnWhenGraceCtxCanceled(t *testing.T) {
	ctrl := gomock.NewController(t)
	conn := mockquic.NewMockEarlyConnection(ctrl)
	conn.EXPECT().CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "").Return(nil)

	s := &Server{}
	s.mutex.Lock()
	s.init()
	s.mutex.Unlock()

	ln := &acceptCancelListener{
		acceptFn: func(context.Context) (quic.EarlyConnection, error) {
			// Simulate Shutdown/Close canceling graceCtx right as Accept returns a valid conn.
			s.graceCancel()
			return conn, nil
		},
	}

	err := s.serveListener(ln)
	require.ErrorIs(t, err, http.ErrServerClosed)
}

func TestClientDoRequestCancelsStreamOnSendHeaderError(t *testing.T) {
	ctrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(ctrl)
	writeErr := errors.New("write failed")
	qstr.EXPECT().Write(gomock.Any()).Return(0, writeErr)
	qstr.EXPECT().CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
	qstr.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))

	cc := &ClientConn{
		requestWriter: newRequestWriter(),
		decoder:       qpack.NewDecoder(),
	}
	str := newRequestStream(
		newStream(qstr, nil, nil, func(io.Reader, uint64) error { return nil }),
		cc.requestWriter,
		nil,
		cc.decoder,
		true,
		defaultMaxResponseHeaderBytes,
		&http.Response{},
		nil,
	)
	req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	require.NoError(t, err)

	res, err := cc.doRequest(req, str)
	require.Nil(t, res)
	require.ErrorIs(t, err, writeErr)
}

func TestClientDoRequestCancelsStreamOnTooMany1xx(t *testing.T) {
	ctrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(ctrl)

	// Build 6 103 Early Hints responses into a single read buffer.
	var respBuf bytes.Buffer
	for range 6 {
		var hdrBuf bytes.Buffer
		enc := qpack.NewEncoder(&hdrBuf)
		require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":status", Value: "103"}))
		frame := (&headersFrame{Length: uint64(hdrBuf.Len())}).Append(nil)
		respBuf.Write(frame)
		respBuf.Write(hdrBuf.Bytes())
	}

	qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(b []byte) (int, error) { return len(b), nil }).AnyTimes()
	qstr.EXPECT().Close().Return(nil)
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(func(b []byte) (int, error) { return respBuf.Read(b) }).AnyTimes()
	qstr.EXPECT().CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
	qstr.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))

	cc := &ClientConn{
		requestWriter: newRequestWriter(),
		decoder:       qpack.NewDecoder(),
	}
	str := newRequestStream(
		newStream(qstr, nil, nil, func(io.Reader, uint64) error { return nil }),
		cc.requestWriter,
		nil,
		cc.decoder,
		true,
		defaultMaxResponseHeaderBytes,
		&http.Response{},
		nil,
	)
	req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	require.NoError(t, err)

	res, err := cc.doRequest(req, str)
	require.Nil(t, res)
	require.ErrorContains(t, err, "too many 1xx")
}
