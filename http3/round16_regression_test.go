package http3

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"

	mockquic "github.com/daeuniverse/quic-go/internal/mocks/quic"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/quicvarint"
	"github.com/quic-go/qpack"
	"go.uber.org/mock/gomock"
)

func TestResponseWriterStripsConnectionSpecificHeaders(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(mockCtrl)
	var wireBuf bytes.Buffer
	qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(p []byte) (int, error) {
		return wireBuf.Write(p)
	}).AnyTimes()

	str := &stream{Stream: qstr}
	rw := newResponseWriter(str, nil, false, nil)
	rw.Header().Set("Connection", "keep-alive")
	rw.Header().Set("Keep-Alive", "timeout=5")
	rw.Header().Set("Proxy-Connection", "keep-alive")
	rw.Header().Set("Transfer-Encoding", "chunked")
	rw.Header().Set("Upgrade", "websocket")
	rw.Header().Set("Te", "trailers")
	rw.Header().Set("X-Allowed", "yes")
	rw.WriteHeader(http.StatusOK)
	if err := rw.FlushError(); err != nil {
		t.Fatalf("FlushError: %v", err)
	}

	fp := frameParser{r: &wireBuf}
	f, err := fp.ParseNext()
	if err != nil {
		t.Fatalf("ParseNext: %v", err)
	}
	hf, ok := f.(*headersFrame)
	if !ok {
		t.Fatalf("got frame %T, want *headersFrame", f)
	}
	hdrBytes := make([]byte, hf.Length)
	if _, err := wireBuf.Read(hdrBytes); err != nil {
		t.Fatalf("read header block: %v", err)
	}
	var sawAllowed bool
	dec := qpack.NewDecoder().Decode(hdrBytes)
	for {
		fld, err := dec()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("qpack Decode: %v", err)
		}
		switch fld.Name {
		case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te":
			t.Fatalf("forbidden connection-specific header emitted in HTTP/3 response: %s=%s", fld.Name, fld.Value)
		case "x-allowed":
			sawAllowed = true
		}
	}
	if !sawAllowed {
		t.Fatal("expected x-allowed header to be preserved")
	}
}

func TestResponseWriterWriteTrailersZeroByteFailureSetsWriteBroken(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(mockCtrl)
	qstr.EXPECT().Write(gomock.Any()).Return(0, errors.New("deadline exceeded"))

	str := &stream{Stream: qstr}
	rw := newResponseWriter(str, nil, false, nil)
	rw.headerWritten = true
	rw.headerComplete = true
	rw.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")

	if err := rw.writeTrailers(); err == nil {
		t.Fatal("expected writeTrailers error, got nil")
	}
	if !rw.writeBroken {
		t.Fatal("writeBroken = false after 0-byte trailer write failure, want true")
	}
	if rw.trailerWritten {
		t.Fatal("trailerWritten = true after failed trailer write, want false")
	}
}

func TestFrameParserDoesNotSkipPushFramesOrUnknownBeforeSettings(t *testing.T) {
	for _, ft := range []uint64{0x3, 0x5, 0xd} {
		var buf bytes.Buffer
		b := quicvarint.Append(nil, ft)
		b = quicvarint.Append(b, 0)
		buf.Write(b)
		fp := frameParser{r: &buf}
		f, err := fp.ParseNext()
		if err != nil {
			t.Fatalf("frame type 0x%x ParseNext error = %v", ft, err)
		}
		if _, isData := f.(*dataFrame); isData {
			t.Fatalf("frame type 0x%x misparsed as dataFrame", ft)
		}
		if _, isHdr := f.(*headersFrame); isHdr {
			t.Fatalf("frame type 0x%x misparsed as headersFrame", ft)
		}
	}

	var ctrl bytes.Buffer
	b := quicvarint.Append(nil, 0x21)
	b = quicvarint.Append(b, 0)
	b = (&settingsFrame{}).Append(b)
	ctrl.Write(b)
	fp := frameParser{r: &ctrl, dontSkipUnknown: true}
	f, err := fp.ParseNext()
	if err != nil {
		t.Fatalf("dontSkipUnknown ParseNext err = %v", err)
	}
	if _, ok := f.(*unknownFrame); !ok {
		t.Fatalf("dontSkipUnknown got %T, want *unknownFrame", f)
	}
}

func TestReadResponse304PreservesGzipHeaders(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(mockCtrl)

	var hdrBuf bytes.Buffer
	enc := qpack.NewEncoder(&hdrBuf)
	_ = enc.WriteField(qpack.HeaderField{Name: ":status", Value: "304"})
	_ = enc.WriteField(qpack.HeaderField{Name: "content-encoding", Value: "gzip"})
	_ = enc.WriteField(qpack.HeaderField{Name: "content-length", Value: "123"})
	wireBytes := (&headersFrame{Length: uint64(hdrBuf.Len())}).Append(nil)
	wireBytes = append(wireBytes, hdrBuf.Bytes()...)
	reader := bytes.NewReader(wireBytes)
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(reader.Read).AnyTimes()
	qstr.EXPECT().Context().Return(context.Background()).AnyTimes()

	qconn := mockquic.NewMockEarlyConnection(mockCtrl)
	h3conn := newConnection(context.Background(), qconn, false, protocol.PerspectiveClient, nil, 0)
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	rs := newRequestStream(
		newStream(qstr, h3conn, nil, nil),
		nil,
		make(chan struct{}, 1),
		qpack.NewDecoder(),
		false,
		1<<20,
		&http.Response{Request: req},
		nil,
	)
	rs.requestedGzip = true
	resp, err := rs.ReadResponse()
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	if resp.Uncompressed {
		t.Fatal("304 response marked Uncompressed=true")
	}
	if !strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		t.Fatalf("304 Content-Encoding stripped: got %q", resp.Header.Get("Content-Encoding"))
	}
	if resp.ContentLength != 123 {
		t.Fatalf("304 ContentLength = %d, want 123", resp.ContentLength)
	}
}

func TestAcquireResponseWriterDoesNotReuseWriterOrHeaderMap(t *testing.T) {
	w1 := acquireResponseWriter(nil, nil, false, nil)
	hdr1 := w1.Header()
	hdr1.Set("X-Req", "one")
	releaseResponseWriter(w1)

	w2 := acquireResponseWriter(nil, nil, false, nil)
	defer releaseResponseWriter(w2)
	if w1 == w2 {
		t.Fatal("acquireResponseWriter reused the same *responseWriter across requests")
	}
	w2.Header().Set("X-Req", "two")
	if got := hdr1.Get("X-Req"); got != "one" {
		t.Fatalf("retained header from previous request was mutated: got %q, want %q", got, "one")
	}
}

func TestWriteRequestHeaderInvalidHeaderDoesNotFireWroteHeaderFieldTrace(t *testing.T) {
	var traced []string
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		WroteHeaderField: func(key string, _ []string) {
			traced = append(traced, key)
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header["Bad\r\nHeader"] = []string{"value"}

	mockCtrl := gomock.NewController(t)
	qstr := mockquic.NewMockStream(mockCtrl)
	rw := newRequestWriter()
	if err := rw.WriteRequestHeader(qstr, req, false); err == nil {
		t.Fatal("expected invalid header error")
	}
	if len(traced) != 0 {
		t.Fatalf("invalid request emitted spurious WroteHeaderField traces: %v", traced)
	}
}
