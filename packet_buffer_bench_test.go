//go:build bench_pool

package quic

import (
	"context"
	"io"
	"testing"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/quic-go/internal/testdata"
	"github.com/daeuniverse/quic-go/internal/wire"
	quicpool "github.com/daeuniverse/quic-go/pool"
)

// Buffer-pool benchmarks: the DATAGRAM receive path (which takes its buffers
// from the injected pool) and the packet-buffer lifecycle (still the ring
// pools for normal and GSO buffers).
//
// Build tag bench_pool: the hooks are pointed at the real dae size-class pool
// (github.com/daeuniverse/outbound/pool), so run them from the dae module
// (which already requires outbound and replaces quic-go with this checkout):
//
//	go test -tags bench_pool github.com/daeuniverse/quic-go -run xxx \
//	    -bench 'PacketBuffer|ReceivedPacketQueue|PacketSend|Datagram|ConnectionEcho'

func installBenchBufferPool(b *testing.B) {
	b.Helper()
	prevGet, prevPut := quicpool.GetBuffer, quicpool.PutBuffer
	quicpool.GetBuffer = pool.GetBuffer
	quicpool.PutBuffer = pool.PutBuffer
	b.Cleanup(func() { quicpool.GetBuffer, quicpool.PutBuffer = prevGet, prevPut })
}

// BenchmarkPacketBuffersBatch32 is the receive path's batch buffer lifecycle:
// one RX batch (32 datagrams, as read by the sys_conn loop) checked out and
// returned.
func BenchmarkPacketBuffersBatch32(b *testing.B) {
	installBenchBufferPool(b)
	batch := make([]*packetBuffer, 32)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		getPacketBuffers(batch)
		releasePacketBuffers(batch)
	}
}

// BenchmarkPacketBuffersMixed16L4 is the GSO-ish batch shape a busy sender
// returns: 16 normal buffers and 4 large (20 KiB) ones.
func BenchmarkPacketBuffersMixed16L4(b *testing.B) {
	installBenchBufferPool(b)
	batch := make([]*packetBuffer, 0, 20)
	normal := make([]*packetBuffer, 16)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		batch = batch[:0]
		getPacketBuffers(normal)
		batch = append(batch, normal...)
		for j := 0; j < 4; j++ {
			batch = append(batch, getLargePacketBuffer())
		}
		releasePacketBuffers(batch)
	}
}

// BenchmarkReceivedPacketQueueBatch32 drives the real receive queue with the
// batch buffer lifecycle the connection run loop sees:
// getPacketBuffers -> PushBatch -> PopBatch -> release.
func BenchmarkReceivedPacketQueueBatch32(b *testing.B) {
	installBenchBufferPool(b)
	const n = 32
	var q receivedPacketQueue
	q.init()
	bufs := make([]*packetBuffer, n)
	pkts := make([]receivedPacket, n)
	out := make([]receivedPacket, n)
	payload := make([]byte, 1200)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		getPacketBuffers(bufs)
		for j := range bufs {
			bufs[j].Data = append(bufs[j].Data, payload...)
			pkts[j] = receivedPacket{buffer: bufs[j], data: bufs[j].Data}
		}
		q.PushBatch(pkts)
		got := q.PopBatch(out)
		for j := 0; j < got; j++ {
			out[j].buffer.Release()
			out[j] = receivedPacket{}
		}
	}
}

// BenchmarkPacketSendGSO simulates one GSO batch on the send path: a 20 KiB
// buffer filled with 14 full segments, then released.
func BenchmarkPacketSendGSO(b *testing.B) {
	installBenchBufferPool(b)
	seg := make([]byte, 1400)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf := getLargePacketBuffer()
		for j := 0; j < 14; j++ {
			buf.Data = append(buf.Data, seg...)
		}
		buf.Release()
	}
}

// BenchmarkPacketSendSingle is the per-packet send path: one 1452 B buffer.
func BenchmarkPacketSendSingle(b *testing.B) {
	installBenchBufferPool(b)
	seg := make([]byte, 1200)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf := getPacketBuffer()
		buf.Data = append(buf.Data, seg...)
		buf.Release()
	}
}

// BenchmarkConnectionEcho is the full loopback receive/send path: a 1 KiB
// message goes over a real connection (UDP sockets, TLS, packet buffers,
// streams) and is echoed back. It shows the pool change's share of the real
// datapath.
func BenchmarkConnectionEcho(b *testing.B) {
	installBenchBufferPool(b)
	tlsConf := testdata.GetTLSConfig()
	tlsConf.NextProtos = []string{"bench"}
	serverConf := tlsConf.Clone()
	clientConf := tlsConf.Clone()
	clientConf.InsecureSkipVerify = true

	ln, err := ListenAddr("127.0.0.1:0", serverConf, &Config{})
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	ctx := context.Background()
	go func() {
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					s, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						_, _ = io.Copy(s, s)
						_ = s.Close()
					}()
				}
			}()
		}
	}()

	conn, err := DialAddr(ctx, ln.Addr().String(), clientConf, &Config{})
	if err != nil {
		b.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		b.Fatal(err)
	}
	msg := make([]byte, 1024)
	buf := make([]byte, len(msg))
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := stream.Write(msg); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(stream, buf); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkDatagramReceivePooledHooks is the receive DATAGRAM loop with the
// injected (dae class) pool: HandleDatagramFrame -> Receive -> ReleaseDatagram.
// On the pre-migration code the same loop goes through utils.Pool instead.
func BenchmarkDatagramReceivePooledHooks(b *testing.B) {
	installBenchBufferPool(b)
	q := newDatagramQueue(nil, nil)
	f := &wire.DatagramFrame{Data: make([]byte, 1200)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q.HandleDatagramFrame(f)
		data, err := q.Receive(context.Background())
		if err != nil {
			b.Fatal(err)
		}
		q.ReleaseDatagram(data)
	}
}

// BenchmarkDatagramSmallPayloadHooks is the same loop with a 100-byte payload,
// which lands in a small size class after the migration.
func BenchmarkDatagramSmallPayloadHooks(b *testing.B) {
	installBenchBufferPool(b)
	q := newDatagramQueue(nil, nil)
	f := &wire.DatagramFrame{Data: make([]byte, 100)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q.HandleDatagramFrame(f)
		data, err := q.Receive(context.Background())
		if err != nil {
			b.Fatal(err)
		}
		q.ReleaseDatagram(data)
	}
}
