package quic

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	"github.com/daeuniverse/quic-go/internal/flowcontrol"
	"github.com/daeuniverse/quic-go/internal/handshake"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/qerr"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestPacketPackerOversizedTokenDoesNotPanic(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	sealer := newMockShortHeaderSealer(mockCtrl)

	tp.initialStream.Write([]byte("client-hello-payload"))
	// Force an oversized token directly on the packer (> MaxPacketBufferSize).
	tp.packer.SetToken(make([]byte, 1450))

	tp.pnManager.EXPECT().PeekPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(1), protocol.PacketNumberLen2).AnyTimes()
	tp.pnManager.EXPECT().PopPacketNumber(protocol.EncryptionInitial).Return(protocol.PacketNumber(1)).AnyTimes()
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), gomock.Any()).Return(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}}).AnyTimes()
	tp.sealingManager.EXPECT().GetInitialSealer().Return(sealer, nil).AnyTimes()
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
	tp.sealingManager.EXPECT().Get0RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()

	// PackCoalescedPacket must not panic when the Initial header+token exceeds maxSize.
	pkt, err := tp.packer.PackCoalescedPacket(false, 1200, time.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Nil(t, pkt)

	// onlyAck must also refuse an overflowing Initial ACK instead of panicking.
	pkt, err = tp.packer.PackCoalescedPacket(true, 1200, time.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Nil(t, pkt)

	// PackConnectionClose must strip the oversized token and emit a valid close packet.
	closePkt, err := tp.packer.PackConnectionClose(&qerr.TransportError{ErrorCode: qerr.InternalError, ErrorMessage: "boom"}, 1200, protocol.Version1)
	require.NoError(t, err)
	require.NotNil(t, closePkt)
	require.Len(t, closePkt.longHdrPackets, 1)
	require.Empty(t, closePkt.longHdrPackets[0].header.Token)
	closePkt.buffer.Release()
}

type round12ConnWindowSender struct {
	hasConnData int
	completed   int
}

func (s *round12ConnWindowSender) onHasConnectionData()                           { s.hasConnData++ }
func (s *round12ConnWindowSender) onHasStreamData(protocol.StreamID, sendStreamI) {}
func (s *round12ConnWindowSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {
}
func (s *round12ConnWindowSender) onStreamCompleted(protocol.StreamID)    { s.completed++ }
func (s *round12ConnWindowSender) updateStreamPriority(protocol.StreamID) {}

func TestReceiveStreamAbandonTriggersConnectionWindowUpdate(t *testing.T) {
	connFC := flowcontrol.NewConnectionFlowController(1000, 1000, nil, &utils.RTTStats{}, utils.DefaultLogger)
	streamFC := flowcontrol.NewStreamFlowController(4, connFC, 1000, 1000, 0, &utils.RTTStats{}, utils.DefaultLogger)
	sender := &round12ConnWindowSender{}
	str := newReceiveStream(4, sender, streamFC)

	// Fill > 25% of the connection receive window and include FIN, then CancelRead without reading.
	require.NoError(t, str.handleStreamFrame(&wire.StreamFrame{
		StreamID: 4,
		Offset:   0,
		Data:     make([]byte, 600),
		Fin:      true,
	}, time.Now()))
	require.Zero(t, sender.hasConnData)

	str.CancelRead(123)
	require.GreaterOrEqual(t, sender.hasConnData, 1, "CancelRead must signal connection window update when abandoning unread data")
	require.Equal(t, 1, sender.completed)
	require.Greater(t, connFC.GetWindowUpdate(time.Now()), protocol.ByteCount(0))

	// Same check on RESET_STREAM path.
	connFC2 := flowcontrol.NewConnectionFlowController(1000, 1000, nil, &utils.RTTStats{}, utils.DefaultLogger)
	streamFC2 := flowcontrol.NewStreamFlowController(8, connFC2, 1000, 1000, 0, &utils.RTTStats{}, utils.DefaultLogger)
	sender2 := &round12ConnWindowSender{}
	str2 := newReceiveStream(8, sender2, streamFC2)

	require.NoError(t, str2.handleResetStreamFrame(&wire.ResetStreamFrame{
		StreamID:  8,
		ErrorCode: 7,
		FinalSize: 600,
	}, time.Now()))
	require.GreaterOrEqual(t, sender2.hasConnData, 1, "handleResetStreamFrame must signal connection window update when abandoning unread data")
	require.Greater(t, connFC2.GetWindowUpdate(time.Now()), protocol.ByteCount(0))
}

func TestEstimateMaxPayloadSizeAccountsForPNAndDatagramFrameHeader(t *testing.T) {
	const mtu = protocol.ByteCount(1200)
	maxPayload := estimateMaxPayloadSize(mtu)
	f := wire.DatagramFrame{DataLenPresent: true}
	maxData := f.MaxDataLen(maxPayload, protocol.Version1)
	f.Data = make([]byte, maxData)

	// Worst-case short header: 1B type + 20B CID + 4B PN + frame + 16B tag <= mtu.
	worstCasePacketLen := 1 + 20 + 4 + f.Length(protocol.Version1) + 16
	require.LessOrEqual(t, worstCasePacketLen, mtu)
	require.Zero(t, estimateMaxPayloadSize(20))
}

func TestHandleNewTokenFrameIgnoresOversizedToken(t *testing.T) {
	store := NewLRUTokenStore(4, 4)
	c := &connection{
		perspective:   protocol.PerspectiveClient,
		config:        &Config{TokenStore: store},
		tokenStoreKey: "example.com",
	}
	require.NoError(t, c.handleNewTokenFrame(&wire.NewTokenFrame{Token: make([]byte, maxInitialTokenLen+1)}))
	require.Nil(t, store.Pop("example.com"))

	require.NoError(t, c.handleNewTokenFrame(&wire.NewTokenFrame{Token: make([]byte, maxInitialTokenLen)}))
	tok := store.Pop("example.com")
	require.NotNil(t, tok)
	require.Len(t, tok.data, maxInitialTokenLen)
}

func TestMaybeGetCryptoPacketDoesNotConsumeAckWhenHeaderExceedsMaxSize(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	sealer := newMockShortHeaderSealer(mockCtrl)

	tp.packer.SetToken(make([]byte, 1450))
	tp.sealingManager.EXPECT().GetInitialSealer().Return(sealer, nil).AnyTimes()
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
	tp.sealingManager.EXPECT().Get0RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable).AnyTimes()

	// GetAckFrame must NOT be called (which would clear hasNewAck) when the
	// Initial header+token alone cannot fit in maxSize.
	tp.ackFramer.EXPECT().GetAckFrame(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)

	pkt, err := tp.packer.PackCoalescedPacket(true, 1200, time.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Nil(t, pkt)

	pkt, err = tp.packer.PackCoalescedPacket(false, 1200, time.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Nil(t, pkt)
}

var _ ackhandler.Frame
