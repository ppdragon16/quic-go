package http3

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"

	"github.com/daeuniverse/quic-go"
)

var (
	_                      quic.Stream = &stateTrackingStream{}
	errWriteOnClosedStream             = errors.New("write on closed stream")
)

// stateTrackingStream is an implementation of quic.Stream that delegates
// to an underlying stream
// it takes care of proxying send and receive errors onto an implementation of
// the errorSetter interface (intended to be occupied by a datagrammer)
// it is also responsible for clearing the stream based on its ID from its
// parent connection, this is done through the streamClearer interface when
// both the send and receive sides are closed
type stateTrackingStream struct {
	quic.Stream

	mx      sync.Mutex
	sendErr error
	recvErr error

	clearer       streamClearer
	setter        errorSetter
	stopAfterFunc func() bool
	br            io.ByteReader
}

type streamClearer interface {
	clearStream(quic.StreamID)
}

type errorSetter interface {
	SetSendError(error)
	SetReceiveError(error)
}

func newStateTrackingStream(s quic.Stream, clearer streamClearer, setter errorSetter) *stateTrackingStream {
	t := &stateTrackingStream{}
	initStateTrackingStream(t, s, clearer, setter)
	return t
}

func initStateTrackingStream(t *stateTrackingStream, s quic.Stream, clearer streamClearer, setter errorSetter) {
	t.Stream = s
	t.clearer = clearer
	t.setter = setter
	t.br, _ = s.(io.ByteReader)
	t.stopAfterFunc = context.AfterFunc(s.Context(), func() {
		t.closeSend(context.Cause(s.Context()))
	})
}

func (s *stateTrackingStream) closeSend(e error) {
	s.mx.Lock()
	defer s.mx.Unlock()

	// clear the stream the first time both the send
	// and receive are finished
	if s.sendErr == nil {
		if s.setter != nil {
			s.setter.SetSendError(e)
		}
		s.sendErr = e
		if s.recvErr != nil {
			s.clearer.clearStream(s.StreamID())
		}
	}
}

func (s *stateTrackingStream) closeReceive(e error) {
	s.mx.Lock()
	defer s.mx.Unlock()

	// clear the stream the first time both the send
	// and receive are finished
	if s.recvErr == nil {
		if s.setter != nil {
			s.setter.SetReceiveError(e)
		}
		s.recvErr = e
		if s.sendErr != nil {
			s.clearer.clearStream(s.StreamID())
		}
	}
}

func (s *stateTrackingStream) Close() error {
	if s.stopAfterFunc != nil {
		s.stopAfterFunc()
	}
	s.closeSend(errWriteOnClosedStream)
	return s.Stream.Close()
}

func (s *stateTrackingStream) CancelWrite(e quic.StreamErrorCode) {
	if s.stopAfterFunc != nil {
		s.stopAfterFunc()
	}
	s.closeSend(&quic.StreamError{StreamID: s.Stream.StreamID(), ErrorCode: e})
	s.Stream.CancelWrite(e)
}

func (s *stateTrackingStream) Write(b []byte) (int, error) {
	n, err := s.Stream.Write(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeSend(err)
	}
	return n, err
}

func (s *stateTrackingStream) CancelRead(e quic.StreamErrorCode) {
	s.closeReceive(&quic.StreamError{StreamID: s.Stream.StreamID(), ErrorCode: e})
	s.Stream.CancelRead(e)
}

func (s *stateTrackingStream) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeReceive(err)
	}
	return n, err
}

func (s *stateTrackingStream) ReadByte() (byte, error) {
	var b byte
	var err error
	if s.br != nil {
		b, err = s.br.ReadByte()
	} else {
		var buf [1]byte
		gotByte := false
		for range 100 {
			n, rerr := s.Stream.Read(buf[:])
			if n > 0 {
				b = buf[0]
				gotByte = true
				if rerr != io.EOF {
					err = rerr
				}
				break
			}
			if rerr != nil {
				err = rerr
				break
			}
		}
		if !gotByte && err == nil {
			err = io.ErrNoProgress
		}
	}
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeReceive(err)
	}
	return b, err
}
