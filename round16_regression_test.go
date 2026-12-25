package quic

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/flowcontrol"
	"github.com/daeuniverse/quic-go/internal/handshake"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/qerr"
	"github.com/daeuniverse/quic-go/internal/wire"
	"github.com/daeuniverse/quic-go/quicvarint"
)

func TestValidateTokenBindsRetrySrcConnID(t *testing.T) {
	tg := handshake.NewTokenGenerator([32]byte{1, 2, 3})
	s := &baseServer{
		config:         populateConfig(nil),
		tokenGenerator: tg,
		maxTokenAge:    time.Hour,
	}
	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4444}
	retrySCID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	tokBytes, err := tg.NewRetryToken(raddr, protocol.ParseConnectionID([]byte{9, 9, 9, 9, 9, 9, 9, 9}), retrySCID)
	if err != nil {
		t.Fatalf("NewRetryToken: %v", err)
	}
	tok, err := tg.DecodeToken(tokBytes)
	if err != nil {
		t.Fatalf("DecodeToken: %v", err)
	}
	if !s.validateToken(tok, raddr, retrySCID) {
		t.Fatal("validateToken rejected matching RetrySrcConnectionID")
	}
	if s.validateToken(tok, raddr, protocol.ParseConnectionID([]byte{0xaa})) {
		t.Fatal("validateToken accepted mismatched/short DestConnectionID for Retry token")
	}
}

func TestStreamsMapExceedingMaxStreamsReturnsStreamLimitError(t *testing.T) {
	sm := newStreamsMap(
		context.Background(),
		nil,
		func(wire.Frame) {},
		func(protocol.StreamID) flowcontrol.StreamFlowController { return nil },
		1,
		1,
		protocol.PerspectiveServer,
		nil,
	)

	// Client-initiated uni stream 6 (num=2 > max=1) must return StreamLimitError with ID 6 (not server-parity 7).
	_, err := sm.GetOrOpenReceiveStream(6)
	var terr *qerr.TransportError
	if !errors.As(err, &terr) {
		t.Fatalf("GetOrOpenReceiveStream(6) err = %T (%v), want *qerr.TransportError", err, err)
	}
	if terr.ErrorCode != qerr.StreamLimitError {
		t.Fatalf("ErrorCode = %v, want StreamLimitError", terr.ErrorCode)
	}
	if !strings.Contains(terr.ErrorMessage, "stream 6") {
		t.Fatalf("ErrorMessage = %q, want stream 6 (client-initiated uni parity)", terr.ErrorMessage)
	}

	// Client-initiated bidi stream 4 (num=2 > max=1) must also return StreamLimitError.
	_, err = sm.GetOrOpenSendStream(4)
	if !errors.As(err, &terr) || terr.ErrorCode != qerr.StreamLimitError {
		t.Fatalf("GetOrOpenSendStream(4) err = %v, want StreamLimitError", err)
	}
}

func TestConnIDManagerRejectsConflictingActiveNewConnID(t *testing.T) {
	activeCID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	activeToken := protocol.StatelessResetToken{0x11, 0x22, 0x33}
	m := newConnIDManager(
		activeCID,
		func(protocol.StatelessResetToken) {},
		func(protocol.StatelessResetToken) {},
		func(wire.Frame) {},
	)
	m.SetStatelessResetToken(activeToken)

	// Identical CID + token is allowed (duplicate frame).
	if err := m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      0,
		ConnectionID:        activeCID,
		StatelessResetToken: activeToken,
	}); err != nil {
		t.Fatalf("duplicate active NEW_CONNECTION_ID rejected: %v", err)
	}

	// Different CID for active seq 0 must trigger ProtocolViolation.
	err := m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      0,
		ConnectionID:        protocol.ParseConnectionID([]byte{9, 9, 9, 9}),
		StatelessResetToken: activeToken,
	})
	var terr *qerr.TransportError
	if !errors.As(err, &terr) || terr.ErrorCode != qerr.ProtocolViolation {
		t.Fatalf("conflicting CID err = %v, want ProtocolViolation", err)
	}

	// Different stateless reset token for active seq 0 must trigger ProtocolViolation.
	err = m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      0,
		ConnectionID:        activeCID,
		StatelessResetToken: protocol.StatelessResetToken{0xff},
	})
	if !errors.As(err, &terr) || terr.ErrorCode != qerr.ProtocolViolation {
		t.Fatalf("conflicting reset token err = %v, want ProtocolViolation", err)
	}
}

func TestSendDatagramRejectsMaxDatagramFrameSizeOne(t *testing.T) {
	c := &connection{version: protocol.Version1}
	c.maxPayloadSizeEstimate.Store(1200)
	c.peerParams.Store(&wire.TransportParameters{MaxDatagramFrameSize: 1})

	err := c.SendDatagram([]byte{})
	var tooLarge *DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("SendDatagram(empty) with max_datagram_frame_size=1 err = %v, want *DatagramTooLargeError", err)
	}
}

func TestPopulateConfigClampsReceiveWindowsAndNegativeTimeouts(t *testing.T) {
	cfg := populateConfig(&Config{
		InitialStreamReceiveWindow:     quicvarint.Max + 100,
		InitialConnectionReceiveWindow: quicvarint.Max + 100,
		HandshakeIdleTimeout:           -5 * time.Second,
		MaxIdleTimeout:                 -10 * time.Second,
	})
	if cfg.InitialStreamReceiveWindow != quicvarint.Max {
		t.Fatalf("InitialStreamReceiveWindow = %d, want %d", cfg.InitialStreamReceiveWindow, quicvarint.Max)
	}
	if cfg.InitialConnectionReceiveWindow != quicvarint.Max {
		t.Fatalf("InitialConnectionReceiveWindow = %d, want %d", cfg.InitialConnectionReceiveWindow, quicvarint.Max)
	}
	if cfg.HandshakeIdleTimeout != protocol.DefaultHandshakeIdleTimeout {
		t.Fatalf("HandshakeIdleTimeout = %v, want default", cfg.HandshakeIdleTimeout)
	}
	if cfg.MaxIdleTimeout != protocol.DefaultIdleTimeout {
		t.Fatalf("MaxIdleTimeout = %v, want default", cfg.MaxIdleTimeout)
	}
	// Marshaling transport parameters must not panic.
	tp := &wire.TransportParameters{
		InitialMaxStreamDataBidiLocal:  protocol.ByteCount(cfg.InitialStreamReceiveWindow),
		InitialMaxData:                 protocol.ByteCount(cfg.InitialConnectionReceiveWindow),
		MaxIdleTimeout:                 cfg.MaxIdleTimeout,
	}
	_ = tp.Marshal(protocol.PerspectiveClient)
}

func TestOutgoingStreamsMapCloseWithErrorIdempotent(t *testing.T) {
	m := newOutgoingStreamsMap[sendStreamI](
		protocol.StreamTypeUni,
		func(protocol.StreamNum) sendStreamI { return nil },
		func(wire.Frame) {},
		nil,
	)
	m.openQueue[1] = make(chan struct{})
	m.CloseWithError(errors.New("first"))
	// Second call must not panic with close of closed channel.
	m.CloseWithError(errors.New("second"))
}
