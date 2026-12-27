package quic

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/mocks"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestSendStreamCloseCanceledZeroAlloc(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
	mockSender.EXPECT().onStreamCompleted(gomock.Any()).AnyTimes()

	str := newSendStream(context.Background(), 42, mockSender, nil)
	str.CancelWrite(123)
	err := str.Close()
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "close called for canceled stream"), "err=%v", err)
	require.True(t, errors.Is(err, errCloseCanceledStream))

	allocs := testing.AllocsPerRun(100, func() {
		str.mutex.Lock()
		str.finishedWriting = false
		str.cancelled = true
		str.closedForShutdown = false
		str.mutex.Unlock()
		if e := str.Close(); e != errCloseCanceledStream {
			t.Fatalf("unexpected error: %v", e)
		}
	})
	require.Equal(t, float64(0), allocs)
}

func TestMaxStreamDataFramePoolAndAckRecycle(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := mocks.NewMockStreamFlowController(mockCtrl)
	str := newReceiveStream(8, nil, mockFC)
	now := time.Now()
	str.queuedMaxStreamData = true
	mockFC.EXPECT().GetWindowUpdate(now).Return(protocol.ByteCount(4096))

	f, ok, hasMore := str.getControlFrame(now)
	require.True(t, ok)
	require.False(t, hasMore)
	msd, isMSD := f.Frame.(*wire.MaxStreamDataFrame)
	require.True(t, isMSD)
	require.Equal(t, &wire.MaxStreamDataFrame{StreamID: 8, MaximumStreamData: 4096}, msd)

	rq := newRetransmissionQueue()
	rq.AppDataAckHandler().OnAcked(msd)

	// Immediately requesting another control frame reuses the recycled frame.
	str.queuedMaxStreamData = true
	mockFC.EXPECT().GetWindowUpdate(now).Return(protocol.ByteCount(8192))
	f2, ok, _ := str.getControlFrame(now)
	require.True(t, ok)
	msd2 := f2.Frame.(*wire.MaxStreamDataFrame)
	require.Equal(t, &wire.MaxStreamDataFrame{StreamID: 8, MaximumStreamData: 8192}, msd2)
	rq.AppDataAckHandler().OnAcked(msd2)
	wire.TrimPools()
}

func TestStreamReleasesDeadlineTimerOnTerminalExit(t *testing.T) {
	t.Run("receiveStream cancel releases timer", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := mocks.NewMockStreamFlowController(mockCtrl)
		mockSender := NewMockStreamSender(mockCtrl)
		mockFC.EXPECT().UpdateHighestReceived(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		mockFC.EXPECT().AddBytesRead(gomock.Any()).AnyTimes()
		mockFC.EXPECT().Abandon().AnyTimes()
		mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
		mockSender.EXPECT().onStreamCompleted(gomock.Any()).AnyTimes()

		str := newReceiveStream(44, mockSender, mockFC)
		require.NoError(t, str.SetReadDeadline(time.Now().Add(time.Minute)))
		done := make(chan error, 1)
		go func() {
			_, err := str.Read(make([]byte, 8))
			done <- err
		}()
		require.Eventually(t, func() bool { return str.readWaiting.Load() }, time.Second, time.Millisecond)
		str.CancelRead(1)
		<-done
		str.mutex.Lock()
		tm := str.deadlineTimer
		str.mutex.Unlock()
		require.Nil(t, tm, "receiveStream must release deadlineTimer on cancel")
	})

	t.Run("receiveStream EOF releases timer", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockFC := mocks.NewMockStreamFlowController(mockCtrl)
		mockSender := NewMockStreamSender(mockCtrl)
		mockFC.EXPECT().UpdateHighestReceived(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		mockFC.EXPECT().AddBytesRead(gomock.Any()).AnyTimes()
		mockSender.EXPECT().onStreamCompleted(gomock.Any()).AnyTimes()

		str := newReceiveStream(45, mockSender, mockFC)
		require.NoError(t, str.SetReadDeadline(time.Now().Add(time.Minute)))
		done := make(chan error, 1)
		go func() {
			_, err := str.Read(make([]byte, 8))
			done <- err
		}()
		require.Eventually(t, func() bool { return str.readWaiting.Load() }, time.Second, time.Millisecond)
		require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Fin: true}, time.Now()))
		require.Equal(t, io.EOF, <-done)
		str.mutex.Lock()
		tm := str.deadlineTimer
		str.mutex.Unlock()
		require.Nil(t, tm, "receiveStream must release deadlineTimer on EOF")
	})

	t.Run("sendStream cancel releases timer", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		mockSender := NewMockStreamSender(mockCtrl)
		mockFC := mocks.NewMockStreamFlowController(mockCtrl)
		mockFC.EXPECT().SendWindowSize().AnyTimes().Return(protocol.ByteCount(0))
		mockFC.EXPECT().IsNewlyBlocked().AnyTimes().Return(false)
		mockSender.EXPECT().onHasStreamData(gomock.Any(), gomock.Any()).AnyTimes()
		mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
		mockSender.EXPECT().onStreamCompleted(gomock.Any()).AnyTimes()

		str := newSendStream(context.Background(), 46, mockSender, mockFC)
		require.NoError(t, str.SetWriteDeadline(time.Now().Add(time.Minute)))
		payload := make([]byte, protocol.MaxPacketBufferSize+128)
		done := make(chan error, 1)
		go func() {
			_, err := str.Write(payload)
			done <- err
		}()
		require.Eventually(t, func() bool { return str.writeWaiting.Load() }, time.Second, time.Millisecond)
		str.CancelWrite(7)
		<-done
		str.mutex.Lock()
		tm := str.deadlineTimer
		str.mutex.Unlock()
		require.Nil(t, tm, "sendStream must release deadlineTimer on cancel")
	})
}
