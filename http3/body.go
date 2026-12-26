package http3

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/quic-go"
)

// A Hijacker allows hijacking of the stream creating part of a quic.Session from a http.Response.Body.
// It is used by WebTransport to create WebTransport streams after a session has been established.
type Hijacker interface {
	Connection() Connection
}

var errTooMuchData = errors.New("peer sent too much data")

// The body is used in the requestBody (for a http.Request) and the responseBody (for a http.Response).
type body struct {
	str *stream

	remainingContentLength int64
	violatedContentLength  bool
	hasContentLength       bool
}

func makeBody(str *stream, contentLength int64) body {
	b := body{str: str}
	if contentLength >= 0 {
		b.hasContentLength = true
		b.remainingContentLength = contentLength
	}
	return b
}

func newBody(str *stream, contentLength int64) *body {
	b := makeBody(str, contentLength)
	return &b
}

func (r *body) StreamID() quic.StreamID { return r.str.StreamID() }

func (r *body) checkContentLengthViolation() error {
	if !r.hasContentLength {
		return nil
	}
	if r.remainingContentLength < 0 || r.remainingContentLength == 0 && r.str.hasMoreData() {
		if !r.violatedContentLength {
			r.str.CancelRead(quic.StreamErrorCode(ErrCodeMessageError))
			r.str.CancelWrite(quic.StreamErrorCode(ErrCodeMessageError))
			r.violatedContentLength = true
		}
		return errTooMuchData
	}
	return nil
}

func (r *body) Read(b []byte) (int, error) {
	if err := r.checkContentLengthViolation(); err != nil {
		return 0, err
	}
	if r.hasContentLength {
		b = b[:min(int64(len(b)), r.remainingContentLength)]
	}
	n, err := r.str.Read(b)
	r.remainingContentLength -= int64(n)
	if err := r.checkContentLengthViolation(); err != nil {
		return n, err
	}
	if errors.Is(err, io.EOF) && r.hasContentLength && r.remainingContentLength > 0 {
		r.str.CancelRead(quic.StreamErrorCode(ErrCodeMessageError))
		return n, io.ErrUnexpectedEOF
	}
	return n, maybeReplaceError(err)
}

func (r *body) Close() error {
	r.str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
	return nil
}

type hijackableBody struct {
	body body

	// only set for the http.Response
	// Invoked once when the user is done with this response:
	// either when Read() errors, or when Close() is called.
	onReqDone   func()
	stopCancel  func() bool
	useCount    *atomic.Int64
	reqDoneOnce sync.Once
}

var _ io.ReadCloser = &hijackableBody{}

func newResponseBody(str *stream, contentLength int64, onReqDone func()) *hijackableBody {
	return &hijackableBody{
		body:      makeBody(str, contentLength),
		onReqDone: onReqDone,
	}
}

func (r *hijackableBody) Read(b []byte) (int, error) {
	n, err := r.body.Read(b)
	if err != nil {
		r.requestDone()
	}
	return n, err
}

func (r *hijackableBody) requestDone() {
	if r.stopCancel != nil || r.useCount != nil || r.onReqDone != nil {
		r.reqDoneOnce.Do(func() {
			if r.stopCancel != nil {
				_ = r.stopCancel()
			}
			if r.useCount != nil {
				r.useCount.Add(-1)
			}
			if r.onReqDone != nil {
				r.onReqDone()
			}
		})
	}
}

func (r *hijackableBody) Close() error {
	r.requestDone()
	// If the EOF was read, CancelRead() is a no-op.
	r.body.str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
	return nil
}
