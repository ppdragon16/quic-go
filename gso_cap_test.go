// SPDX-License-Identifier: AGPL-3.0-only

package quic

import (
	"bytes"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/internal/ackhandler"
	mockackhandler "github.com/daeuniverse/quic-go/internal/mocks/ackhandler"
	"github.com/daeuniverse/quic-go/internal/protocol"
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
