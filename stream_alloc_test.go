package quic

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/daeuniverse/quic-go/internal/mocks"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"go.uber.org/mock/gomock"
)

func TestSendStreamLazyContext(t *testing.T) {
	newStream := func(t *testing.T, ctx context.Context) *sendStream {
		t.Helper()
		ctrl := gomock.NewController(t)
		sender := NewMockStreamSender(ctrl)
		sender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
		sender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
		sender.EXPECT().onStreamCompleted(gomock.Any()).AnyTimes()
		fc := mocks.NewMockStreamFlowController(ctrl)
		return newSendStream(ctx, 4, sender, fc)
	}

	t.Run("nil parent panics", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic on nil parent context")
			}
		}()
		var s sendStream
		initSendStream(&s, nil, 4, nil, nil)
	})

	t.Run("close then context", func(t *testing.T) {
		s := newStream(t, context.Background())
		if s.ctx != nil || s.writeChan != nil {
			t.Fatalf("expected lazy ctx and writeChan to start nil")
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		ctx := s.Context()
		if ctx.Err() != context.Canceled {
			t.Fatalf("Err = %v, want context.Canceled", ctx.Err())
		}
		if cause := context.Cause(ctx); cause != context.Canceled {
			t.Fatalf("Cause = %v, want context.Canceled", cause)
		}
	})

	t.Run("cancelWrite then context", func(t *testing.T) {
		s := newStream(t, context.Background())
		s.CancelWrite(42)
		ctx := s.Context()
		var se *StreamError
		if !errors.As(context.Cause(ctx), &se) || se.ErrorCode != 42 {
			t.Fatalf("Cause = %v, want StreamError(42)", context.Cause(ctx))
		}
	})

	t.Run("close then cancelWrite preserves close cause", func(t *testing.T) {
		s := newStream(t, context.Background())
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		s.CancelWrite(99)
		if cause := context.Cause(s.Context()); cause != context.Canceled {
			t.Fatalf("Cause = %v, want context.Canceled", cause)
		}
	})

	t.Run("parent canceled before close preserves parent cause", func(t *testing.T) {
		parentErr := errors.New("parent boom")
		parent, cancel := context.WithCancelCause(context.Background())
		cancel(parentErr)
		s := newStream(t, parent)
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if cause := context.Cause(s.Context()); !errors.Is(cause, parentErr) {
			t.Fatalf("Cause = %v, want %v", cause, parentErr)
		}
	})

	t.Run("concurrent context and close/cancelWrite", func(t *testing.T) {
		for range 50 {
			s := newStream(t, context.Background())
			var wg sync.WaitGroup
			wg.Add(3)
			go func() { defer wg.Done(); _ = s.Context() }()
			go func() { defer wg.Done(); _ = s.Close() }()
			go func() { defer wg.Done(); s.CancelWrite(7) }()
			wg.Wait()
			if s.Context().Err() == nil {
				t.Fatal("expected context to be canceled")
			}
		}
	})

	t.Run("receive stream lazy readChan", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		rs := newReceiveStream(protocol.StreamID(1), NewMockStreamSender(ctrl), mocks.NewMockStreamFlowController(ctrl))
		if rs.readChan != nil {
			t.Fatal("expected readChan to start nil")
		}
	})
}

func TestFrameSorter2FastQueuePool(t *testing.T) {
	payload := []byte("abcd")
	// Warm pools through 4 -> 8 -> 16.
	for range 2 {
		var fs frameSorter2
		for i := range 10 {
			if err := fs.Push(payload, protocol.ByteCount(i*len(payload)), nil); err != nil {
				t.Fatalf("Push: %v", err)
			}
		}
		fs.Release()
		if fs.queue.buf != nil {
			t.Fatal("expected queue.buf nil after Release")
		}
	}
	allocs := testing.AllocsPerRun(50, func() {
		var fs frameSorter2
		for i := range 10 {
			if err := fs.Push(payload, protocol.ByteCount(i*len(payload)), nil); err != nil {
				t.Fatalf("Push: %v", err)
			}
		}
		fs.Release()
	})
	if allocs != 0 {
		t.Fatalf("allocs = %.1f, want 0", allocs)
	}
}
