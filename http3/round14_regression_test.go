package http3

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/daeuniverse/quic-go"
	mockquic "github.com/daeuniverse/quic-go/internal/mocks/quic"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/quic-go/qpack"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type zeroReadStream struct {
	quic.Stream
	reads int
}

func (z *zeroReadStream) Read([]byte) (int, error) {
	z.reads++
	return 0, nil
}

func TestStateTrackingStreamReadByteNoProgress(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().Context().Return(context.Background()).AnyTimes()
	qstr.EXPECT().StreamID().Return(protocol.StreamID(0)).AnyTimes()

	z := &zeroReadStream{Stream: qstr}
	sts := newStateTrackingStream(z, &connection{streams: map[protocol.StreamID]*datagrammer{}}, nil)

	b, err := sts.ReadByte()
	require.ErrorIs(t, err, io.ErrNoProgress)
	require.Equal(t, byte(0), b)
	require.Equal(t, 100, z.reads)
}

func TestBodyReadDetectsTruncatedContentLength(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	var wireData bytes.Buffer
	wireData.Write((&dataFrame{Length: 3}).Append(nil))
	wireData.WriteString("abc")

	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
		return wireData.Read(p)
	}).AnyTimes()
	qstr.EXPECT().CancelRead(quic.StreamErrorCode(ErrCodeMessageError))

	hstr := &stream{Stream: qstr}
	b := newBody(hstr, 10)
	got, err := io.ReadAll(b)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Equal(t, "abc", string(got))
}

func TestClientStreamReadContinuesPastTrailerToEOF(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	var qpackBuf bytes.Buffer
	enc := qpack.NewEncoder(&qpackBuf)
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: "x-trailer", Value: "ok"}))

	var wireData bytes.Buffer
	wireData.Write((&headersFrame{Length: uint64(qpackBuf.Len())}).Append(nil))
	wireData.Write(qpackBuf.Bytes())

	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
		return wireData.Read(p)
	}).AnyTimes()

	var parsedTrailer http.Header
	h3c := &connection{perspective: protocol.PerspectiveClient, decoder: qpack.NewDecoder()}
	hstr := newStream(qstr, h3c, nil, func(r io.Reader, l uint64) error {
		hdr, err := h3c.decodeTrailers(r, l, 4096)
		if err != nil {
			return err
		}
		parsedTrailer = hdr
		return nil
	})

	buf := make([]byte, 16)
	n, err := hstr.Read(buf)
	require.Equal(t, 0, n)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, "ok", parsedTrailer.Get("X-Trailer"))
}
