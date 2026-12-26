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
		connection:    connection{decoder: qpack.NewDecoder()},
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
		connection:    connection{decoder: qpack.NewDecoder()},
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

func TestParseHeadersRejectsDuplicatePseudoHeaders(t *testing.T) {
	_, err := requestFromHeaders([]qpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.com"},
		{Name: ":path", Value: "/"},
	})
	require.ErrorContains(t, err, "duplicate pseudo header: :method")

	err = updateResponseFromHeaders(&http.Response{}, []qpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: ":status", Value: "404"},
	})
	require.ErrorContains(t, err, "duplicate pseudo header: :status")
}

func TestParseTrailersValidatesFields(t *testing.T) {
	invalidCases := []qpack.HeaderField{
		{Name: "Upper-Case", Value: "v"},
		{Name: "bad@name", Value: "v"},
		{Name: "x-ok", Value: "bad\nval"},
		{Name: "connection", Value: "close"},
		{Name: "transfer-encoding", Value: "chunked"},
		{Name: "te", Value: "gzip"},
		{Name: "te", Value: "trailers"},
	}
	for _, hf := range invalidCases {
		_, err := parseTrailers([]qpack.HeaderField{hf})
		require.Error(t, err, "expected error for trailer %+v", hf)
	}
	hdr, err := parseTrailers([]qpack.HeaderField{
		{Name: "x-checksum", Value: "abc123"},
	})
	require.NoError(t, err)
	require.Equal(t, "abc123", hdr.Get("X-Checksum"))
}

func TestParseSettingsFrameTruncatedInternalPayloadReturnsUnexpectedEOF(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		// SETTINGS frame (0x04), len=1, setting ID 0x08 with missing value.
		{name: "missing_value", raw: []byte{0x04, 0x01, 0x08}},
		// SETTINGS frame (0x04), len=1, truncated 2-byte varint setting ID.
		{name: "truncated_varint_id", raw: []byte{0x04, 0x01, 0x41}},
		// SETTINGS frame (0x04), len=2, setting ID 0x08 + truncated 2-byte varint value.
		{name: "truncated_varint_val", raw: []byte{0x04, 0x02, 0x08, 0x41}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := frameParser{r: bytes.NewReader(tc.raw)}
			_, err := fp.ParseNext()
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		})
	}
}

func TestReadResponseResetsTrailerAndUncompressedAfter1xx(t *testing.T) {
	ctrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(ctrl)

	encodeResp := func(fields ...qpack.HeaderField) []byte {
		var hdrBuf bytes.Buffer
		enc := qpack.NewEncoder(&hdrBuf)
		for _, f := range fields {
			require.NoError(t, enc.WriteField(f))
		}
		var out bytes.Buffer
		out.Write((&headersFrame{Length: uint64(hdrBuf.Len())}).Append(nil))
		out.Write(hdrBuf.Bytes())
		return out.Bytes()
	}

	var respBuf bytes.Buffer
	respBuf.Write(encodeResp(
		qpack.HeaderField{Name: ":status", Value: "103"},
		qpack.HeaderField{Name: "trailer", Value: "X-Leaked"},
		qpack.HeaderField{Name: "content-encoding", Value: "gzip"},
	))
	respBuf.Write(encodeResp(
		qpack.HeaderField{Name: ":status", Value: "200"},
	))

	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(func(b []byte) (int, error) { return respBuf.Read(b) }).AnyTimes()

	cc := &ClientConn{
		requestWriter: newRequestWriter(),
		connection:    connection{decoder: qpack.NewDecoder()},
	}
	str := newRequestStream(
		newStream(qstr, nil, nil, func(io.Reader, uint64) error { return nil }),
		cc.requestWriter,
		nil,
		cc.decoder,
		false, // compression enabled
		defaultMaxResponseHeaderBytes,
		&http.Response{},
		nil,
	)
	str.requestedGzip = true

	res1xx, err := str.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, 103, res1xx.StatusCode)
	require.NotNil(t, res1xx.Trailer)
	// 1xx responses carry no body, so transparent gzip must not activate.
	require.False(t, res1xx.Uncompressed)
	// Simulate stale Uncompressed state on the reused Response struct and verify
	// ReadResponse resets it on the final response.
	res1xx.Uncompressed = true

	resFinal, err := str.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, 200, resFinal.StatusCode)
	require.Nil(t, resFinal.Trailer)
	require.False(t, resFinal.Uncompressed)
}

func TestFrameParserTruncatedHeaderVarintReturnsUnexpectedEOF(t *testing.T) {
	// 2-byte varint prefix (0x41) truncated after 1 byte -> io.ErrUnexpectedEOF.
	fp := frameParser{r: bytes.NewReader([]byte{0x41})}
	_, err := fp.ParseNext()
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)

	// Valid type byte (0x00 DATA) followed by EOF before length -> io.ErrUnexpectedEOF.
	fp = frameParser{r: bytes.NewReader([]byte{0x00})}
	_, err = fp.ParseNext()
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)

	// Clean EOF at frame boundary -> io.EOF.
	fp = frameParser{r: bytes.NewReader(nil)}
	_, err = fp.ParseNext()
	require.ErrorIs(t, err, io.EOF)
}
