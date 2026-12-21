package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/daeuniverse/quic-go"
	mockquic "github.com/daeuniverse/quic-go/internal/mocks/quic"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/quicvarint"
	"go.uber.org/mock/gomock"
)

func TestTruncatedFramesReturnUnexpectedEOF(t *testing.T) {
	t.Run("truncated DATA frame", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		buf := bytes.NewBuffer((&dataFrame{Length: 10}).Append(nil))
		buf.WriteString("hello") // only 5 of 10 bytes
		qstr := mockquic.NewMockStream(ctrl)
		qstr.EXPECT().Read(gomock.Any()).DoAndReturn(buf.Read).AnyTimes()
		conn := mockquic.NewMockEarlyConnection(ctrl)
		str := newStream(qstr, newConnection(context.Background(), conn, false, protocol.PerspectiveClient, nil, 0), nil, func(io.Reader, uint64) error { return nil })

		out := make([]byte, 16)
		n, err := str.Read(out)
		if n != 5 || err != nil {
			t.Fatalf("first Read = (%d, %v), want (5, nil)", n, err)
		}
		n, err = str.Read(out)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("second Read = (%d, %v), want io.ErrUnexpectedEOF", n, err)
		}
	})

	t.Run("truncated server trailer frame", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		buf := bytes.NewBuffer((&headersFrame{Length: 8}).Append(nil))
		buf.WriteString("abc") // truncated trailer payload
		qstr := mockquic.NewMockStream(ctrl)
		qstr.EXPECT().Read(gomock.Any()).DoAndReturn(buf.Read).AnyTimes()
		conn := mockquic.NewMockEarlyConnection(ctrl)
		str := newStream(qstr, newConnection(context.Background(), conn, false, protocol.PerspectiveServer, nil, 0), nil, func(io.Reader, uint64) error { return nil })

		_, err := str.Read(make([]byte, 16))
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("Read truncated server trailer = %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("truncated unknown frame", func(t *testing.T) {
		b := quicvarint.Append(nil, 0x21) // unknown frame type
		b = quicvarint.Append(b, 10)      // declared length 10
		b = append(b, "abc"...)           // only 3 bytes
		fp := frameParser{r: bytes.NewReader(b)}
		_, err := fp.ParseNext()
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("ParseNext truncated unknown frame = %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("client decodeTrailers zero bytes before EOF", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		conn := mockquic.NewMockEarlyConnection(ctrl)
		c := newConnection(context.Background(), conn, false, protocol.PerspectiveClient, nil, 0)
		_, err := c.decodeTrailers(bytes.NewReader(nil), 4, 1024)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("decodeTrailers empty EOF = %v, want io.ErrUnexpectedEOF", err)
		}
	})
}

func TestHijackerWithoutConnectionTracingKeyDoesNotPanic(t *testing.T) {
	ctrl := gomock.NewController(t)
	qconn := mockquic.NewMockEarlyConnection(ctrl)
	// Context deliberately has no quic.ConnectionTracingKey.
	qconn.EXPECT().Context().Return(context.Background()).AnyTimes()

	uniStream := mockquic.NewMockStream(ctrl)
	streamBytes := bytes.NewReader(quicvarint.Append(nil, 0x42)) // unknown uni stream type
	uniStream.EXPECT().Read(gomock.Any()).DoAndReturn(streamBytes.Read).AnyTimes()

	accepted := false
	qconn.EXPECT().AcceptUniStream(gomock.Any()).DoAndReturn(func(context.Context) (quic.ReceiveStream, error) {
		if !accepted {
			accepted = true
			return uniStream, nil
		}
		return nil, io.EOF
	}).AnyTimes()

	c := newConnection(context.Background(), qconn, false, protocol.PerspectiveServer, nil, 0)
	called := make(chan quic.ConnectionTracingID, 1)
	c.handleUnidirectionalStreams(func(st StreamType, id quic.ConnectionTracingID, str quic.ReceiveStream, err error) bool {
		called <- id
		return true
	})

	if id := <-called; id != 0 {
		t.Fatalf("hijacker tracing ID = %v, want zero value", id)
	}
}
