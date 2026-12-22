package quic

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	"github.com/daeuniverse/quic-go/internal/flowcontrol"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"

	"go.uber.org/mock/gomock"
)

func TestFramerBlockedNonIncrementalDoesNotStarveSiblingWithIncrementalActive(t *testing.T) {
	ctrl := gomock.NewController(t)
	n1 := NewMockSendStreamI(ctrl)
	n2 := NewMockSendStreamI(ctrl)
	i1 := NewMockSendStreamI(ctrl)

	f := newFramer(flowcontrol.NewConnectionFlowController(0, 0, nil, nil, nil))
	n1.EXPECT().priority().Return(defaultUrgency, false, uint32(0)).AnyTimes()
	n2.EXPECT().priority().Return(defaultUrgency, false, uint32(0)).AnyTimes()
	i1.EXPECT().priority().Return(defaultUrgency, true, uint32(0)).AnyTimes()

	f.AddActiveStream(4, n1)
	f.AddActiveStream(8, n2)
	f.AddActiveStream(12, i1)

	// Start with LastSendWasIncremental = true so non-incremental goes first.
	f.streamQueue[defaultUrgency].LastSendWasIncremental = true

	n1.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(ackhandler.StreamFrame{}, nil, true).AnyTimes()
	n2.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(
		ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: 8, Data: make([]byte, 120), DataLenPresent: true}},
		nil, false,
	).Times(1)
	i1.EXPECT().popStreamFrame(gomock.Any(), protocol.Version1).Return(
		ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: 12, Data: make([]byte, 120), DataLenPresent: true}},
		nil, true,
	).AnyTimes()

	sawN2 := false
	for range 4 {
		_, sfs, _ := f.Append(nil, nil, 130, time.Now(), protocol.Version1)
		for _, sf := range sfs {
			if sf.Frame.StreamID == 8 {
				sawN2 = true
			}
		}
	}
	if !sawN2 {
		t.Fatal("higher-ID non-incremental stream n2 was starved by blocked n1 while incremental i1 was active")
	}
}

type round11ReceiveFC struct {
	flowcontrol.StreamFlowController
	update protocol.ByteCount
}

func (f *round11ReceiveFC) GetWindowUpdate(time.Time) protocol.ByteCount { return f.update }
func (f *round11ReceiveFC) Abandon()                                     {}

type round11StreamSender struct{}

func (round11StreamSender) onHasConnectionData()                                                {}
func (round11StreamSender) onHasStreamData(protocol.StreamID, sendStreamI)                      {}
func (round11StreamSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {}
func (round11StreamSender) onStreamCompleted(protocol.StreamID)                                 {}
func (round11StreamSender) updateStreamPriority(protocol.StreamID)                              {}

func TestReceiveStreamGetControlFrameSkipsZeroMaxStreamDataAndCancelClearsQueue(t *testing.T) {
	fc := &round11ReceiveFC{update: 0}
	s := newReceiveStream(4, round11StreamSender{}, fc)
	s.queuedMaxStreamData = true

	f, ok, hasMore := s.getControlFrame(time.Now())
	if ok || hasMore || f.Frame != nil {
		t.Fatalf("getControlFrame with 0 window update = (%v, %v, %v), want none", f.Frame, ok, hasMore)
	}

	// CancelRead must clear queuedMaxStreamData so only STOP_SENDING is emitted.
	fc.update = 65536
	s.queuedMaxStreamData = true
	s.CancelRead(42)

	f, ok, hasMore = s.getControlFrame(time.Now())
	if !ok {
		t.Fatal("expected STOP_SENDING control frame after CancelRead")
	}
	if _, isStop := f.Frame.(*wire.StopSendingFrame); !isStop {
		t.Fatalf("got frame %T, want *wire.StopSendingFrame", f.Frame)
	}
	if hasMore {
		t.Fatal("hasMore = true after CancelRead, want false (no stale MAX_STREAM_DATA)")
	}
}

type round11IncomingStream struct {
	id     protocol.StreamID
	closed bool
}

func (s *round11IncomingStream) closeForShutdown(error) { s.closed = true }

func TestIncomingStreamsMapConcurrentAcceptNoLostWakeup(t *testing.T) {
	m := newIncomingStreamsMap(
		protocol.StreamTypeBidi,
		func(num protocol.StreamNum) *round11IncomingStream {
			return &round11IncomingStream{id: num.StreamID(protocol.StreamTypeBidi, protocol.PerspectiveClient)}
		},
		10,
		func(wire.Frame) {},
	)

	const waiters = 4
	results := make(chan *round11IncomingStream, waiters)
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for range waiters {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := m.AcceptStream(ctx)
			if err != nil {
				t.Errorf("AcceptStream failed: %v", err)
				return
			}
			results <- s
		}()
	}

	// Give waiters a brief moment to park on newStreamChan, then open 4 streams in one jump.
	time.Sleep(15 * time.Millisecond)
	if _, err := m.GetOrOpenStream(protocol.StreamNum(waiters)); err != nil {
		t.Fatalf("GetOrOpenStream: %v", err)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent AcceptStream callers hung due to lost wakeup")
	}
	if len(results) != waiters {
		t.Fatalf("accepted %d streams, want %d", len(results), waiters)
	}
}

type round11DummyRawConn struct {
	local net.Addr
}

func (c *round11DummyRawConn) ReadPacket() (receivedPacket, error) { return receivedPacket{}, nil }
func (c *round11DummyRawConn) WritePacket([]byte, net.Addr, []byte, uint16, protocol.ECN) (int, error) {
	return 0, nil
}
func (c *round11DummyRawConn) Close() error                    { return nil }
func (c *round11DummyRawConn) LocalAddr() net.Addr             { return c.local }
func (c *round11DummyRawConn) SetReadDeadline(time.Time) error { return nil }
func (c *round11DummyRawConn) capabilities() connCapabilities  { return connCapabilities{} }

func TestSendConnMigrationUpdatesPacketInfoOOB(t *testing.T) {
	baseLocal := &net.UDPAddr{IP: net.IPv6unspecified, Port: 443}
	rc := &round11DummyRawConn{local: baseLocal}

	infoV6 := packetInfo{addr: netip.MustParseAddr("2001:db8::1")}
	remV6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::2"), Port: 12345}
	sc := newSendConn(rc, remV6, infoV6, utils.DefaultLogger)

	if got := sc.LocalAddr().(*net.UDPAddr).IP.String(); got != "2001:db8::1" {
		t.Fatalf("initial LocalAddr = %s, want 2001:db8::1", got)
	}

	// Migrate peer from IPv6 to IPv4 with new packetInfo.
	infoV4 := packetInfo{addr: netip.MustParseAddr("192.0.2.1")}
	remV4 := &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: 54321}
	sc.setRemotePath(remV4, infoV4)

	rem := sc.remote.Load()
	if rem.info != infoV4 {
		t.Fatalf("migrated info = %+v, want %+v", rem.info, infoV4)
	}
	if got := sc.LocalAddr().(*net.UDPAddr).IP.String(); got != "192.0.2.1" {
		t.Fatalf("migrated LocalAddr = %s, want 192.0.2.1", got)
	}

	// SetRemoteAddr migrating family without packetInfo must clear mismatched-family info.
	sc.SetRemoteAddr(remV6)
	if sc.remote.Load().info.addr.IsValid() {
		t.Fatalf("cross-family SetRemoteAddr retained stale packetInfo: %+v", sc.remote.Load().info)
	}
}

func TestLRUTokenStoreInvalidCapacitiesDoNotPanic(t *testing.T) {
	for _, tc := range [][2]int{{0, 1}, {-1, 1}, {1, 0}, {1, -5}} {
		store := NewLRUTokenStore(tc[0], tc[1])
		store.Put("example.com", &ClientToken{})
		if tok := store.Pop("example.com"); tok != nil {
			t.Fatalf("store(%d, %d) returned %v, want nil", tc[0], tc[1], tok)
		}
	}
}

func TestIncomingStreamsMapGetOrOpenAfterCloseDoesNotPanic(t *testing.T) {
	m := newIncomingStreamsMap(
		protocol.StreamTypeBidi,
		func(num protocol.StreamNum) *round11IncomingStream {
			return &round11IncomingStream{id: num.StreamID(protocol.StreamTypeBidi, protocol.PerspectiveClient)}
		},
		10,
		func(wire.Frame) {},
	)
	closeErr := errors.New("closed")
	m.CloseWithError(closeErr)
	if _, err := m.GetOrOpenStream(1); !errors.Is(err, closeErr) {
		t.Fatalf("GetOrOpenStream after CloseWithError err = %v, want %v", err, closeErr)
	}
}

func TestListenUDPForTargetEmptyHostUsesIPv4(t *testing.T) {
	conn, err := listenUDPForTarget(&net.UDPAddr{Port: 443})
	if err != nil {
		t.Fatalf("listenUDPForTarget(empty IP): %v", err)
	}
	defer conn.Close()
	la, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || la.IP.To4() == nil {
		t.Fatalf("LocalAddr = %v, want IPv4 UDPAddr", conn.LocalAddr())
	}
}
