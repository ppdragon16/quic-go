package quic

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	"github.com/daeuniverse/quic-go/internal/flowcontrol"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestLongHeaderPacket0RTTDatagramIsAckEliciting(t *testing.T) {
	p := &longHeaderPacket{
		header:       &wire.ExtendedHeader{Header: wire.Header{Type: protocol.PacketType0RTT}},
		ackEliciting: true,
	}
	require.True(t, p.IsAckEliciting())

	pNoData := &longHeaderPacket{
		header: &wire.ExtendedHeader{Header: wire.Header{Type: protocol.PacketType0RTT}},
	}
	require.False(t, pNoData.IsAckEliciting())
}

func TestFramerNonIncrementalBlockedDoesNotStarveSibling(t *testing.T) {
	ctrl := gomock.NewController(t)
	s0 := NewMockSendStreamI(ctrl)
	s4 := NewMockSendStreamI(ctrl)

	framer := newFramer(flowcontrol.NewConnectionFlowController(0, 0, nil, nil, nil))
	// Same urgency, both non-incremental (incremental == false).
	s0.EXPECT().priority().Return(defaultUrgency, false, uint32(0)).AnyTimes()
	s4.EXPECT().priority().Return(defaultUrgency, false, uint32(0)).AnyTimes()

	framer.AddActiveStream(0, s0)
	framer.AddActiveStream(4, s4)

	// S0 is flow-control blocked (returns nil frame, hasMore=true).
	s0.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{}, nil, true).Times(1)
	// S4 has data ready and must not be starved by S0.
	sf4 := ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: 4, Data: []byte("hello")}}
	s4.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(sf4, nil, false).Times(1)

	_, streamFrames, _ := framer.Append(nil, nil, 1200, time.Now(), protocol.Version1)
	require.Len(t, streamFrames, 1)
	require.Equal(t, protocol.StreamID(4), streamFrames[0].Frame.StreamID)
	// S0 must remain queued for subsequent rounds once its window opens.
	require.True(t, framer.HasData())

	// Next round: S0 unblocks and sends.
	sf0 := ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: 0, Data: []byte("world")}}
	s0.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(sf0, nil, false).Times(1)
	_, streamFrames, _ = framer.Append(nil, nil, 1200, time.Now(), protocol.Version1)
	require.Len(t, streamFrames, 1)
	require.Equal(t, protocol.StreamID(0), streamFrames[0].Frame.StreamID)
	require.False(t, framer.HasData())
}
