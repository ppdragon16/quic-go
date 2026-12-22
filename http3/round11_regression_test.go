package http3

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	"github.com/quic-go/qpack"
	utls "github.com/refraction-networking/utls"
)

type round11RecStream struct {
	quic.Stream
	buf bytes.Buffer
}

func (s *round11RecStream) Write(p []byte) (int, error) { return s.buf.Write(p) }
func (s *round11RecStream) StreamID() quic.StreamID     { return 0 }

func TestResponseWriterTrailerValidationAndEmptySlice(t *testing.T) {
	raw := &round11RecStream{}
	str := &stream{Stream: raw}
	w := newResponseWriter(str, nil, false, nil)

	// Forbidden Trailer:-prefixed headers must be ignored, and empty trailer slices
	// must NOT emit a 0-byte HEADERS frame.
	w.Header().Set(http.TrailerPrefix+"Connection", "close")
	w.Header().Set(http.TrailerPrefix+"Te", "trailers")
	w.Header().Set(http.TrailerPrefix+":status", "200")
	w.Header().Set(http.TrailerPrefix+"", "bad")
	w.Header()[http.TrailerPrefix+"X-Empty"] = nil

	if err := w.writeTrailers(); err != nil {
		t.Fatalf("writeTrailers: %v", err)
	}
	if raw.buf.Len() != 0 {
		t.Fatalf("expected no HEADERS frame for forbidden/empty trailers, got %d bytes", raw.buf.Len())
	}

	// Valid non-empty trailer must still be emitted cleanly.
	w.Header().Set(http.TrailerPrefix+"X-Checksum", "abc123")
	if err := w.writeTrailers(); err != nil {
		t.Fatalf("writeTrailers valid: %v", err)
	}
	if raw.buf.Len() == 0 {
		t.Fatal("expected HEADERS frame for valid trailer")
	}
	fp := &frameParser{r: bytes.NewReader(raw.buf.Bytes())}
	f, err := fp.ParseNext()
	if err != nil {
		t.Fatalf("ParseNext: %v", err)
	}
	hf, ok := f.(*headersFrame)
	if !ok || hf.Length == 0 {
		t.Fatalf("got frame %T (len=%v), want non-empty *headersFrame", f, hf)
	}
	dec := qpack.NewDecoder()
	hdrs, err := parseTrailersIncremental(dec.Decode(raw.buf.Bytes()[raw.buf.Len()-int(hf.Length):]), 1024)
	if err != nil {
		t.Fatalf("parseTrailersIncremental: %v", err)
	}
	if len(hdrs) != 1 || hdrs.Get("X-Checksum") != "abc123" {
		t.Fatalf("decoded trailers = %+v, want single X-Checksum=abc123", hdrs)
	}
}

func TestTransportCanceledDialDoesNotPoisonNextRequest(t *testing.T) {
	var attempts atomic.Int32
	dialStarted := make(chan struct{})
	firstDone := make(chan struct{})
	sentinelErr := errors.New("second-attempt-ran")

	tr := &Transport{
		Dial: func(ctx context.Context, _ string, _ *utls.Config, _ *quic.Config) (quic.EarlyConnection, error) {
			if attempts.Add(1) == 1 {
				close(dialStarted)
				<-ctx.Done()
				close(firstDone)
				return nil, ctx.Err()
			}
			return nil, sentinelErr
		},
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	req1, _ := http.NewRequestWithContext(ctx1, http.MethodGet, "https://example.invalid/", nil)
	done1 := make(chan error, 1)
	go func() {
		_, err := tr.RoundTrip(req1)
		done1 <- err
	}()
	<-dialStarted
	cancel1()
	if err := <-done1; !errors.Is(err, context.Canceled) {
		t.Fatalf("first RoundTrip err = %v, want context.Canceled", err)
	}
	<-firstDone
	// Give the dial goroutine a moment to complete deferred cleanup.
	time.Sleep(15 * time.Millisecond)

	// Second request with a fresh context MUST trigger a fresh dial instead of
	// receiving the first request's stale context.Canceled error.
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.invalid/", nil)
	_, err := tr.RoundTrip(req2)
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("second RoundTrip err = %v, want %v (attempts=%d)", err, sentinelErr, attempts.Load())
	}
}

type round11CloseRecorderConn struct {
	quic.Connection
	closedCode atomic.Int64
	closed     atomic.Bool
}

func (c *round11CloseRecorderConn) CloseWithError(code quic.ApplicationErrorCode, _ string) error {
	c.closedCode.Store(int64(code))
	c.closed.Store(true)
	return nil
}

func TestDecodeTrailersClosesConnOnQPACKError(t *testing.T) {
	rec := &round11CloseRecorderConn{}
	c := &connection{
		Connection: rec,
		decoder:    qpack.NewDecoder(),
	}
	// 1-byte truncated QPACK header block triggers a QPACK decompression error.
	_, err := c.decodeTrailers(bytes.NewReader([]byte{0xff}), 1, 1024)
	if err == nil {
		t.Fatal("expected error from malformed QPACK trailer block")
	}
	if !rec.closed.Load() {
		t.Fatal("expected connection to be closed on QPACK trailer decompression error")
	}
	if got := ErrCode(rec.closedCode.Load()); got != ErrCodeQPACKDecompressionFailed {
		t.Fatalf("closed with error code %v, want %v", got, ErrCodeQPACKDecompressionFailed)
	}
}

func TestResponseHeaderValidationRejectsTETrailersAndBadStatus(t *testing.T) {
	encFields := func(fields ...qpack.HeaderField) []byte {
		var buf bytes.Buffer
		enc := qpack.NewEncoder(&buf)
		for _, f := range fields {
			if err := enc.WriteField(f); err != nil {
				t.Fatalf("WriteField: %v", err)
			}
		}
		_ = enc.Close()
		return buf.Bytes()
	}

	// RFC 9114 §4.2: TE: trailers is only permitted in requests, never responses.
	dec := qpack.NewDecoder()
	raw := encFields(
		qpack.HeaderField{Name: ":status", Value: "200"},
		qpack.HeaderField{Name: "te", Value: "trailers"},
	)
	if _, err := parseHeadersIncremental(dec.Decode(raw), false, 1024); err == nil {
		t.Fatal("response with TE: trailers was accepted, want error")
	}

	// Malformed :status values must be rejected.
	for _, bad := range []string{"-1", "+200", "0200", "99", "1000", "000"} {
		rawBad := encFields(qpack.HeaderField{Name: ":status", Value: bad})
		rsp := &http.Response{}
		if err := updateResponseFromHeadersIncremental(rsp, dec.Decode(rawBad), 1024); err == nil {
			t.Fatalf(":status %q was accepted, want error", bad)
		}
	}
}

func TestLowerHeaderNameMatchesStringsToLower(t *testing.T) {
	for _, in := range []string{"Content-Type", "content-type", ":status", "X-Custom-Header", "X-Ünicode"} {
		if got, want := lowerHeaderName(in), strings.ToLower(in); got != want {
			t.Fatalf("lowerHeaderName(%q) = %q, want %q", in, got, want)
		}
	}
}
