// SPDX-License-Identifier: AGPL-3.0-only

package quic

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	mockackhandler "github.com/daeuniverse/quic-go/internal/mocks/ackhandler"
	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Linux rejects a UDP_SEGMENT send of more than 128 segments with EINVAL,
// which costs the connection its GSO for good (send_conn marks gotGSOError and
// falls back to one syscall per packet). The batch used to be bounded by the
// 20 KiB buffer alone, which holds hundreds of the short packets DATAGRAM
// traffic produces; it is closed at maxGSOSegments now.
func TestConnectionGSOBatchIsCappedAtMaxSegments(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	sph := mockackhandler.NewMockSentPacketHandler(mockCtrl)
	tc := newServerTestConnection(t,
		mockCtrl,
		nil,
		true,
		connectionOptHandshakeConfirmed(),
		connectionOptSentPacketHandler(sph),
	)

	sph.EXPECT().SendMode(gomock.Any()).Return(ackhandler.SendAny).AnyTimes()
	sph.EXPECT().TimeUntilSend().Return(time.Time{}).AnyTimes()
	sph.EXPECT().SentPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	sph.EXPECT().GetLossDetectionTimeout().Return(time.Time{}).AnyTimes()
	sph.EXPECT().ECNMode(gomock.Any()).Return(protocol.ECT1).AnyTimes()

	const pktSize = 150
	// 3 full batches of these fit the 20 KiB buffer only if the segment count
	// is capped: 20480/150 leaves room for more than 3*maxGSOSegments.
	require.Greater(t, int(tc.conn.maxPacketSize())/pktSize, 0)
	const num = 3 * maxGSOSegments
	for i := 0; i < num; i++ {
		data := bytes.Repeat([]byte{byte(i)}, pktSize)
		tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(buffer *packetBuffer, _ protocol.ByteCount, _ time.Time, _ protocol.Version) (shortHeaderPacket, error) {
				buffer.Data = append(buffer.Data, data...)
				return shortHeaderPacket{PacketNumber: protocol.PacketNumber(i)}, nil
			},
		)
	}
	tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, errNothingToPack).AnyTimes()

	batches := make(chan int, 16)
	tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(p []byte, gsoSize uint16, _ protocol.ECN) error {
			batches <- len(p) / int(gsoSize)
			return nil
		}).AnyTimes()

	errChan := make(chan error, 1)
	go func() { errChan <- tc.conn.run() }()
	tc.conn.scheduleSending()

	var got []int
	deadline := time.After(2 * time.Second)
	for len(got) < 3 {
		select {
		case n := <-batches:
			got = append(got, n)
		case <-deadline:
			t.Fatalf("only %d batches sent, want 3", len(got))
		}
	}
	for i, n := range got {
		if n > maxGSOSegments {
			t.Fatalf("batch %d carried %d segments, over the %d-segment cap", i, n, maxGSOSegments)
		}
	}
	require.Equal(t, []int{maxGSOSegments, maxGSOSegments, maxGSOSegments}, got)

	// test teardown
	tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
	tc.conn.destroy(nil)
	select {
	case err := <-errChan:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
	}
}

// Regression test for silent permanent DATAGRAM drop under GSO when a small
// datagram is followed by a larger datagram. Exercises real packetPacker +
// datagramQueue + connection.sendPacketsWithGSO for both:
//  1. [60B, 1200B]: appendPacketLazy avoids a 20 KiB GSO buffer for pkt 1 and
//     flushes it immediately so pkt 2 packs at full maxSize.
//  2. [60B, 60B, 1200B]: pkts 1+2 coalesce into a 2-segment GSO batch, pkt 3
//     hits cappedByGSO (segSize < maxSize) without being dropped or stranded,
//     flushes the 2-segment GSO batch, and immediately packs at full maxSize.
func TestGSOSmallThenLargeDatagramNotDropped(t *testing.T) {
	runCase := func(t *testing.T, payloads [][]byte, wantBatches int) {
		mockCtrl := gomock.NewController(t)
		sph := mockackhandler.NewMockSentPacketHandler(mockCtrl)
		tc := newServerTestConnection(t,
			mockCtrl,
			&Config{DisablePathMTUDiscovery: true},
			true,
			connectionOptHandshakeConfirmed(),
			connectionOptSentPacketHandler(sph),
		)
		mtu := NewMockMTUDiscoverer(mockCtrl)
		mtu.EXPECT().CurrentSize().Return(protocol.ByteCount(1350)).AnyTimes()
		mtu.EXPECT().ShouldSendProbe(gomock.Any()).Return(false).AnyTimes()
		tc.conn.mtuDiscoverer = mtu
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()

		tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
		sealer := newMockShortHeaderSealer(mockCtrl)
		var nextPN protocol.PacketNumber = 1
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.Encryption1RTT).DoAndReturn(
			func(protocol.EncryptionLevel) (protocol.PacketNumber, protocol.PacketNumberLen) {
				return nextPN, protocol.PacketNumberLen2
			},
		).AnyTimes()
		tp.pnManager.EXPECT().PopPacketNumber(protocol.Encryption1RTT).DoAndReturn(
			func(protocol.EncryptionLevel) protocol.PacketNumber {
				pn := nextPN
				nextPN++
				return pn
			},
		).AnyTimes()
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil).AnyTimes()
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
		tp.framer.EXPECT().HasData().Return(false).AnyTimes()

		tc.conn.packer = tp.packer

		sph.EXPECT().SendMode(gomock.Any()).Return(ackhandler.SendAny).AnyTimes()
		sph.EXPECT().TimeUntilSend().Return(time.Time{}).AnyTimes()
		sph.EXPECT().SentPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		sph.EXPECT().GetLossDetectionTimeout().Return(time.Time{}).AnyTimes()
		sph.EXPECT().ECNMode(gomock.Any()).Return(protocol.ECNNon).AnyTimes()

		for _, payload := range payloads {
			f := wire.GetDatagramFrame()
			f.DataLenPresent = true
			f.Data = append(f.Data[:0], payload...)
			require.NoError(t, tp.datagramQueue.Add(f))
		}
		require.Greater(t, tp.datagramQueue.PeekNextLen(protocol.Version1), protocol.ByteCount(0))

		type sentWrite struct {
			data    []byte
			gsoSize uint16
		}
		var mu sync.Mutex
		var writes []sentWrite
		doneCh := make(chan struct{}, 16)
		tc.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(p []byte, gsoSize uint16, _ protocol.ECN) error {
				cp := append([]byte(nil), p...)
				mu.Lock()
				writes = append(writes, sentWrite{data: cp, gsoSize: gsoSize})
				mu.Unlock()
				doneCh <- struct{}{}
				return nil
			},
		).AnyTimes()

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		tc.conn.scheduleSending()

		deadline := time.After(2 * time.Second)
		for i := 0; i < wantBatches; i++ {
			select {
			case <-doneCh:
			case <-deadline:
				mu.Lock()
				got := len(writes)
				mu.Unlock()
				t.Fatalf("only %d writes sent, want %d (datagram queue still has data=%v)", got, wantBatches, tp.datagramQueue.HasData())
			}
		}

		require.False(t, tp.datagramQueue.HasData(), "datagram queue should be completely drained")
		require.Equal(t, protocol.ByteCount(0), tp.datagramQueue.PeekNextLen(protocol.Version1))

		mu.Lock()
		var allWire []byte
		gotWrites := append([]sentWrite(nil), writes...)
		for _, w := range gotWrites {
			allWire = append(allWire, w.data...)
		}
		mu.Unlock()

		require.Len(t, gotWrites, wantBatches)
		if len(payloads) == 2 {
			// [60B, 1200B]: first packet should flush alone (normal buffer), second at full maxSize.
			require.Equal(t, int(gotWrites[0].gsoSize), len(gotWrites[0].data), "60B datagram before 1200B should flush as single packet")
			require.GreaterOrEqual(t, len(gotWrites[1].data), 1200, "1200B datagram should pack at full maxSize")
		} else if len(payloads) == 3 {
			// [60B, 60B, 1200B]: first two coalesce into a 2-segment GSO batch, third packs at full maxSize.
			require.Equal(t, 2*int(gotWrites[0].gsoSize), len(gotWrites[0].data), "two 60B datagrams should coalesce into 2-segment GSO batch")
			require.GreaterOrEqual(t, len(gotWrites[1].data), 1200, "1200B datagram after cappedByGSO should pack at full maxSize")
		}

		for i, payload := range payloads {
			require.True(t, bytes.Contains(allWire, payload), "payload %d (%dB) was dropped or not sent", i, len(payload))
		}

		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		tc.conn.destroy(nil)
		select {
		case err := <-errChan:
			require.NoError(t, err)
		case <-time.After(3 * time.Second):
			t.Fatal("timeout")
		}
	}

	t.Run("small then large (60B then 1200B)", func(t *testing.T) {
		small := bytes.Repeat([]byte("A"), 60)
		large := bytes.Repeat([]byte("B"), 1200)
		runCase(t, [][]byte{small, large}, 2)
	})

	t.Run("two small then large (60B, 60B, 1200B) hits cappedByGSO", func(t *testing.T) {
		small1 := bytes.Repeat([]byte("X"), 60)
		small2 := bytes.Repeat([]byte("Y"), 60)
		large := bytes.Repeat([]byte("Z"), 1200)
		// First two 60B datagrams coalesce into 1 GSO batch, then 1200B goes in batch 2.
		runCase(t, [][]byte{small1, small2, large}, 2)
	})
}
