package quic

import (
	"errors"
	"sync"
	"testing"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
)

func TestEarlyConnVersionNegotiationDestroysWithoutRecreating(t *testing.T) {
	s := &connection{
		perspective:          protocol.PerspectiveClient,
		version:              protocol.Version1,
		config:               &Config{Versions: []Version{protocol.Version1, protocol.Version2}},
		logger:               utils.DefaultLogger,
		closeChan:            make(chan closeError, 1),
		earlyConnReadyClosed: true,
	}

	vnPkt := wire.ComposeVersionNegotiation(
		protocol.ArbitraryLenConnectionID{1, 2, 3, 4},
		protocol.ArbitraryLenConnectionID{5, 6, 7, 8},
		[]protocol.Version{protocol.Version2},
	)
	s.handleVersionNegotiationPacket(receivedPacket{data: vnPkt})

	select {
	case ce := <-s.closeChan:
		var vnErr *VersionNegotiationError
		if !errors.As(ce.err, &vnErr) {
			t.Fatalf("closeChan err = %T (%v), want *VersionNegotiationError", ce.err, ce.err)
		}
		var recreateErr *errCloseForRecreating
		if errors.As(ce.err, &recreateErr) {
			t.Fatalf("must not emit errCloseForRecreating after earlyConnReadyClosed")
		}
	default:
		t.Fatal("expected closeChan to receive VersionNegotiationError")
	}
}

func TestPeerParamsAtomicAccessDuring0RTT(t *testing.T) {
	s := &connection{
		perspective: protocol.PerspectiveClient,
		version:     protocol.Version1,
	}
	s.peerParams.Store(&wire.TransportParameters{
		InitialMaxStreamDataUni:        1024,
		InitialMaxStreamDataBidiLocal:  2048,
		InitialMaxStreamDataBidiRemote: 4096,
		MaxDatagramFrameSize:           1200,
	})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			s.peerParams.Store(&wire.TransportParameters{
				InitialMaxStreamDataUni:        protocol.ByteCount(1024 + i),
				InitialMaxStreamDataBidiLocal:  protocol.ByteCount(2048 + i),
				InitialMaxStreamDataBidiRemote: protocol.ByteCount(4096 + i),
				MaxDatagramFrameSize:           protocol.ByteCount(i % 2 * 1200),
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			_ = s.supportsDatagrams()
			p := s.peerParams.Load()
			if p == nil {
				t.Errorf("unexpected nil peerParams")
				return
			}
		}
	}()
	wg.Wait()
}
