package quic

import (
	"testing"
	"time"
)

func TestReleaseBufferPools(t *testing.T) {
	getPacketBuffer().Release()
	getLargePacketBuffer().Release()
	datagrams := getDatagramBufPool()
	datagrams.Put(datagrams.Get())

	bufferStats, largeStats, _ := PacketBufferPoolStats()
	if bufferStats.Occupancy == 0 || largeStats.Occupancy == 0 {
		t.Fatalf("expected packet buffers before release: normal=%d large=%d", bufferStats.Occupancy, largeStats.Occupancy)
	}
	if datagrams.pool.Len() == 0 {
		t.Fatal("expected datagram buffers before release")
	}

	ReleaseBufferPools()

	bufferStats, largeStats, _ = PacketBufferPoolStats()
	if bufferStats.Occupancy != 0 || largeStats.Occupancy != 0 {
		t.Fatalf("packet buffers remain after release: normal=%d large=%d", bufferStats.Occupancy, largeStats.Occupancy)
	}
	if got := datagrams.pool.Len(); got != 0 {
		t.Fatalf("datagram buffers remain after release: %d", got)
	}
}

func TestIdleBufferPoolRelease(t *testing.T) {
	oldDelay := bufferPoolReleaseDelay
	bufferPoolReleaseDelay = 20 * time.Millisecond
	defer func() { bufferPoolReleaseDelay = oldDelay }()

	quicConnectionStarted()
	released := false
	defer func() {
		if !released {
			quicConnectionEnded()
		}
	}()

	getPacketBuffer().Release()
	getLargePacketBuffer().Release()
	datagrams := getDatagramBufPool()
	datagrams.Put(datagrams.Get())

	// An active connection, even an idle one, keeps the pools intact.
	time.Sleep(60 * time.Millisecond)
	bufferStats, largeStats, _ := PacketBufferPoolStats()
	if bufferStats.Occupancy == 0 || largeStats.Occupancy == 0 {
		t.Fatalf("idle release ran while a connection was active: normal=%d large=%d", bufferStats.Occupancy, largeStats.Occupancy)
	}
	if datagrams.pool.Len() == 0 {
		t.Fatal("datagram buffers were released while a connection was active")
	}

	quicConnectionEnded()
	released = true

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bufferStats, largeStats, _ = PacketBufferPoolStats()
		if bufferStats.Occupancy == 0 && largeStats.Occupancy == 0 && datagrams.pool.Len() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("pools were not released after idle: normal=%d large=%d datagram=%d",
		bufferStats.Occupancy, largeStats.Occupancy, datagrams.pool.Len())
}
