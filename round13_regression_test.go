package quic

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	"github.com/daeuniverse/quic-go/internal/mocks"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
	"github.com/daeuniverse/quic-go/quicvarint"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestFitAckFrameTrimsOldestRangesAndRequeuePreservesAck(t *testing.T) {
	ack := &wire.AckFrame{
		AckRanges: []wire.AckRange{
			{Smallest: 200, Largest: 200},
			{Smallest: 180, Largest: 180},
			{Smallest: 160, Largest: 160},
			{Smallest: 140, Largest: 140},
			{Smallest: 120, Largest: 120},
			{Smallest: 100, Largest: 100},
		},
	}
	fullLen := ack.Length(protocol.Version1)
	fitted, fittedLen := fitAckFrame(ack, fullLen-2, protocol.Version1)
	require.NotNil(t, fitted)
	require.LessOrEqual(t, fittedLen, fullLen-2)
	require.Equal(t, protocol.PacketNumber(200), fitted.LargestAcked())

	// If even a single-range ACK cannot fit, fitAckFrame returns nil.
	tooSmall, _ := fitAckFrame(ack, 1, protocol.Version1)
	require.Nil(t, tooSmall)

	// RequeueAck restores hasNewAck on ReceivedPacketHandler so Initial ACKs are not lost.
	_, rph := ackhandler.NewAckHandler(0, 1200, &utils.RTTStats{}, false, false, protocol.PerspectiveClient, nil, utils.DefaultLogger, nil)
	now := time.Now()
	require.NoError(t, rph.ReceivedPacket(1, protocol.ECNUnsupported, protocol.EncryptionInitial, now, true))
	require.NotNil(t, rph.GetAckFrame(protocol.EncryptionInitial, now, true))
	require.Nil(t, rph.GetAckFrame(protocol.EncryptionInitial, now, true))
	requeueAck(rph, protocol.EncryptionInitial)
	require.NotNil(t, rph.GetAckFrame(protocol.EncryptionInitial, now, true))
}

func TestDatagramQueueHandle0RTTRejectionDrainsAndGatesUntilReset(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	f := wire.GetDatagramFrame()
	f.Data = []byte("0rtt-payload")
	require.NoError(t, q.Add(f))
	require.True(t, q.HasData())

	q.Handle0RTTRejection()
	require.False(t, q.HasData())
	require.Nil(t, q.Peek())

	// Further sends before NextConnection -> UseResetMaps fail with Err0RTTRejected.
	f2 := wire.GetDatagramFrame()
	f2.Data = []byte("blocked")
	require.ErrorIs(t, q.Add(f2), Err0RTTRejected)

	// After UseResetMaps, 1-RTT datagrams succeed again.
	q.UseResetMaps()
	f3 := wire.GetDatagramFrame()
	f3.Data = []byte("1rtt-payload")
	require.NoError(t, q.Add(f3))
	require.True(t, q.HasData())
	popped := q.Peek()
	require.NotNil(t, popped)
	require.Equal(t, []byte("1rtt-payload"), popped.Data)
	q.Pop()
}

func TestPacketHandlerMapRejectsMutationsAfterClose(t *testing.T) {
	m := newPacketHandlerMap(func(closePacket) {}, utils.DefaultLogger)
	m.Close(errors.New("closed"))

	id1 := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	id2 := protocol.ParseConnectionID([]byte{5, 6, 7, 8})
	require.False(t, m.Add(id1, newClosedRemoteConn()))
	require.False(t, m.AddWithConnID(id1, id2, newClosedRemoteConn()))
	m.ReplaceWithClosed([]protocol.ConnectionID{id1}, nil)
	_, ok := m.Get(id1)
	require.False(t, ok)

	tok := protocol.StatelessResetToken{1, 2, 3}
	m.AddResetToken(tok, newClosedRemoteConn())
	_, ok = m.GetByResetToken(tok)
	require.False(t, ok)
}

func TestValidateConfigConcurrentReadOnly(t *testing.T) {
	shared := &Config{
		MaxIncomingStreams:         1<<60 + 5,
		MaxIncomingUniStreams:      1<<60 + 5,
		MaxStreamReceiveWindow:     1<<62 + 5,
		MaxConnectionReceiveWindow: 1<<62 + 5,
		InitialPacketSize:          protocol.MaxPacketBufferSize + 100,
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				require.NoError(t, validateConfig(shared))
				pop := populateConfig(shared)
				require.Equal(t, uint16(protocol.MaxPacketBufferSize), pop.InitialPacketSize)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, uint16(protocol.MaxPacketBufferSize+100), shared.InitialPacketSize)
}

func TestTransportDialNilTLSConfigReturnsError(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()

	tr := &Transport{Conn: pc}
	defer tr.Close()

	_, err = tr.Dial(context.Background(), pc.LocalAddr(), nil, nil)
	require.Error(t, err)
	_, err = tr.DialEarly(context.Background(), pc.LocalAddr(), nil, nil)
	require.Error(t, err)
}

func TestReceiveStreamReadByteFinalByteDefersEOFForVarint(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := mocks.NewMockStreamFlowController(mockCtrl)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(4, mockSender, mockFC)

	now := time.Now()
	// Two-byte QUIC varint encoding 42 (0x40, 0x2a) ending with FIN.
	data := []byte{0x40, 0x2a}
	mockFC.EXPECT().UpdateHighestReceived(protocol.ByteCount(len(data)), true, now)
	mockFC.EXPECT().AddBytesRead(protocol.ByteCount(1)).Return(false, false).Times(2)
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: data, Fin: true}, now))

	v, err := quicvarint.Read(quicvarint.NewReader(str))
	require.NoError(t, err)
	require.Equal(t, uint64(42), v)

	// The next ReadByte must return io.EOF and mark the stream completed.
	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(4))
	_, err = str.ReadByte()
	require.ErrorIs(t, err, io.EOF)
}

func TestReceiveStreamReadByteFastPathQueuesMaxStreamDataAndRespectsDeadline(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockFC := mocks.NewMockStreamFlowController(mockCtrl)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(8, mockSender, mockFC)

	now := time.Now()
	mockFC.EXPECT().UpdateHighestReceived(protocol.ByteCount(4), false, now)
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{Data: []byte{1, 2, 3, 4}}, now))

	// First ReadByte populates currentFrame via slow path.
	mockFC.EXPECT().AddBytesRead(protocol.ByteCount(1)).Return(false, false)
	b, err := str.ReadByte()
	require.NoError(t, err)
	require.Equal(t, byte(1), b)

	// Expired deadline must take precedence over buffered data in ReadByte.
	require.NoError(t, str.SetReadDeadline(time.Now().Add(-time.Second)))
	_, err = str.ReadByte()
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, str.SetReadDeadline(time.Time{}))

	// Fast-path ReadByte triggering a stream window update must set queuedMaxStreamData
	// so getControlFrame actually emits MAX_STREAM_DATA.
	mockFC.EXPECT().AddBytesRead(protocol.ByteCount(1)).Return(true, false)
	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(8), str)
	b, err = str.ReadByte()
	require.NoError(t, err)
	require.Equal(t, byte(2), b)

	mockFC.EXPECT().GetWindowUpdate(now).Return(protocol.ByteCount(1024))
	f, ok, hasMore := str.getControlFrame(now)
	require.True(t, ok, "getControlFrame dropped MAX_STREAM_DATA after ReadByte fast path")
	require.False(t, hasMore)
	require.Equal(t, &wire.MaxStreamDataFrame{StreamID: 8, MaximumStreamData: 1024}, f.Frame)
}
