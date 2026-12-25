package quic

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/handshake"
	mockackhandler "github.com/daeuniverse/quic-go/internal/mocks/ackhandler"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/qerr"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type stubCryptoStreamHandler struct {
	cryptoStreamHandler
	used0RTT bool
}

func (s *stubCryptoStreamHandler) ConnectionState() handshake.ConnectionState {
	return handshake.ConnectionState{Used0RTT: s.used0RTT}
}

func TestHandleHandshakeCompleteRejects0RTTParamDowngrade(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	sc := NewMockSendConn(mockCtrl)
	sc.EXPECT().capabilities().Return(connCapabilities{}).AnyTimes()

	// Simulate multi-packet handshake flight: Used0RTT is false when
	// EncryptedExtensions arrives, and true once server Finished completes.
	cs := &stubCryptoStreamHandler{used0RTT: false}

	origDCID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	hsDCID := protocol.ParseConnectionID([]byte{9, 10, 11, 12})
	c := &connection{
		conn:                  sc,
		perspective:           protocol.PerspectiveClient,
		origDestConnID:        origDCID,
		handshakeDestConnID:   hsDCID,
		handshakeCompleteChan: make(chan struct{}),
		cryptoStreamHandler:   cs,
		logger:                utils.DefaultLogger,
	}
	c.restoredPeerParams = &wire.TransportParameters{
		InitialMaxData:                  1000,
		InitialMaxStreamDataBidiLocal:   1000,
		InitialMaxStreamDataBidiRemote:  1000,
		InitialMaxStreamDataUni:         1000,
		MaxBidiStreamNum:                10,
		MaxUniStreamNum:                 10,
		ActiveConnectionIDLimit:         4,
		OriginalDestinationConnectionID: origDCID,
		InitialSourceConnectionID:       hsDCID,
	}
	c.peerParams.Store(c.restoredPeerParams)

	// Server sends reduced InitialMaxData before Used0RTT flips to true.
	reduced := *c.restoredPeerParams
	reduced.InitialMaxData = 500
	require.NoError(t, c.handleTransportParameters(&reduced))

	// Once Finished completes with Used0RTT=true, handleHandshakeComplete must
	// reject the downgraded limits with PROTOCOL_VIOLATION and must not close
	// handshakeCompleteChan.
	cs.used0RTT = true
	err := c.handleHandshakeComplete(time.Now())
	var te *qerr.TransportError
	require.ErrorAs(t, err, &te)
	require.Equal(t, qerr.ProtocolViolation, te.ErrorCode)
	select {
	case <-c.handshakeCompleteChan:
		t.Fatal("handshakeCompleteChan must not be closed on 0-RTT param downgrade")
	default:
	}
}

type noopCryptoStreamHandler struct {
	cryptoStreamHandler
}

func (*noopCryptoStreamHandler) SetHandshakeConfirmed() {}

func TestHandleHandshakeConfirmedNilMTUDiscovererDoesNotPanic(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	sc := NewMockSendConn(mockCtrl)
	sc.EXPECT().capabilities().Return(connCapabilities{DF: true}).AnyTimes()
	sph := mockackhandler.NewMockSentPacketHandler(mockCtrl)
	sph.EXPECT().DropPackets(protocol.EncryptionHandshake, gomock.Any())
	rph := mockackhandler.NewMockReceivedPacketHandler(mockCtrl)
	rph.EXPECT().DropPackets(protocol.EncryptionHandshake)
	csm := newCryptoStreamManager(nil, newCryptoStream(), nil)

	c := &connection{
		conn:                  sc,
		config:                populateConfig(nil),
		perspective:           protocol.PerspectiveClient,
		droppedInitialKeys:    true,
		sentPacketHandler:     sph,
		receivedPacketHandler: rph,
		retransmissionQueue:   newRetransmissionQueue(),
		cryptoStreamManager:   csm,
		cryptoStreamHandler:   &noopCryptoStreamHandler{},
		logger:                utils.DefaultLogger,
		mtuDiscoverer:         nil, // not initialized if handleHandshakeComplete errored before applyTransportParameters
	}
	require.NoError(t, c.handleHandshakeConfirmed(time.Now()))
}

func TestHandlePacketCoreStopsCoalescedPacketsAfterCloseLocal(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	sph := mockackhandler.NewMockSentPacketHandler(mockCtrl)
	sph.EXPECT().ReceivedBytes(gomock.Any(), gomock.Any())
	unpacker := NewMockUnpacker(mockCtrl)
	unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(nil, errors.New("fatal protocol violation"))
	// UnpackShortHeader MUST NOT be called for the trailing coalesced 1-RTT packet.

	dcid := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	hdr := &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketTypeHandshake,
			DestConnectionID: dcid,
			SrcConnectionID:  protocol.ParseConnectionID([]byte{5, 6, 7, 8}),
			Length:           4,
			Version:          protocol.Version1,
		},
		PacketNumber:    1,
		PacketNumberLen: protocol.PacketNumberLen1,
	}
	buf, err := hdr.Append(nil, protocol.Version1)
	require.NoError(t, err)
	buf = append(buf, 0, 0, 0) // remaining bytes to match Length=4 (1B PN + 3B payload)
	// Append a coalesced short-header packet with the same DCID.
	buf = append(buf, 0x40)
	buf = append(buf, dcid.Bytes()...)
	buf = append(buf, 0xaa, 0xbb, 0xcc, 0xdd)

	c := &connection{
		version:           protocol.Version1,
		srcConnIDLen:      dcid.Len(),
		perspective:       protocol.PerspectiveClient,
		sentPacketHandler: sph,
		unpacker:          unpacker,
		closeChan:         make(chan closeError, 1),
		logger:            utils.DefaultLogger,
	}
	pktBuf := getPacketBuffer()
	pktBuf.Data = append(pktBuf.Data[:0], buf...)
	rp := receivedPacket{
		data:   pktBuf.Data,
		buffer: pktBuf,
	}
	c.handlePacketCore(rp, false)
	require.True(t, c.closing.Load())
}

func TestServerRejectsShortDCIDWithInvalidOrNonRetryToken(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	phm := NewMockPacketHandlerManager(mockCtrl)
	phm.EXPECT().Get(gomock.Any()).Return(nil, false).AnyTimes()

	tg := handshake.NewTokenGenerator([32]byte{1, 2, 3})
	s := &baseServer{
		connHandler:    phm,
		tokenGenerator: tg,
		config:         populateConfig(nil),
		logger:         utils.DefaultLogger,
	}
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
	shortDCID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})

	t.Run("garbage token", func(t *testing.T) {
		p := receivedPacket{
			remoteAddr: remote,
			buffer:     getPacketBuffer(),
			data:       make([]byte, protocol.MinInitialPacketSize),
		}
		hdr := &wire.Header{
			Type:             protocol.PacketTypeInitial,
			DestConnectionID: shortDCID,
			Token:            []byte("not-a-valid-token"),
		}
		err := s.handleInitialImpl(p, hdr)
		require.EqualError(t, err, "too short connection ID")
	})

	t.Run("valid non-retry NEW_TOKEN", func(t *testing.T) {
		tok, err := tg.NewToken(remote)
		require.NoError(t, err)
		p := receivedPacket{
			remoteAddr: remote,
			buffer:     getPacketBuffer(),
			data:       make([]byte, protocol.MinInitialPacketSize),
		}
		hdr := &wire.Header{
			Type:             protocol.PacketTypeInitial,
			DestConnectionID: shortDCID,
			Token:            tok,
		}
		err = s.handleInitialImpl(p, hdr)
		require.EqualError(t, err, "too short connection ID")
	})
}
