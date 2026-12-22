package quic

import (
	"sync"
	"sync/atomic"
	"time"
)

// bufferPoolReleaseDelay is kept as a variable so tests can shorten the idle
// interval. Production waits a little before dropping the pools so a brief
// reconnect does not discard the working set.
const defaultBufferPoolReleaseDelay = 30 * time.Second

var bufferPoolReleaseDelay = defaultBufferPoolReleaseDelay

var (
	activeQUICConnections atomic.Int64

	bufferPoolReleaseMu         sync.Mutex
	bufferPoolReleaseTimer      *time.Timer
	bufferPoolReleaseGeneration uint64
)

// quicConnectionStarted registers a connection main loop. While any connection
// is alive (including one carrying only QUIC datagrams), the idle release timer
// is cancelled: its buffers are not idle cache.
func quicConnectionStarted() {
	bufferPoolReleaseMu.Lock()
	activeQUICConnections.Add(1)
	bufferPoolReleaseGeneration++
	if bufferPoolReleaseTimer != nil {
		bufferPoolReleaseTimer.Stop()
		bufferPoolReleaseTimer = nil
	}
	bufferPoolReleaseMu.Unlock()
}

// quicConnectionEnded unregisters a connection main loop. After the last live
// connection ends, schedule a delayed release of the package-level buffer
// pools. A connection starting before the timer fires invalidates the timer.
func quicConnectionEnded() {
	bufferPoolReleaseMu.Lock()
	remaining := activeQUICConnections.Add(-1)
	if remaining != 0 {
		bufferPoolReleaseMu.Unlock()
		return
	}
	bufferPoolReleaseGeneration++
	generation := bufferPoolReleaseGeneration
	if bufferPoolReleaseTimer != nil {
		bufferPoolReleaseTimer.Stop()
	}
	bufferPoolReleaseTimer = time.AfterFunc(bufferPoolReleaseDelay, func() {
		releaseBufferPoolsIfIdle(generation)
	})
	bufferPoolReleaseMu.Unlock()
}

func releaseBufferPoolsIfIdle(generation uint64) {
	bufferPoolReleaseMu.Lock()
	if generation != bufferPoolReleaseGeneration || activeQUICConnections.Load() != 0 {
		bufferPoolReleaseMu.Unlock()
		return
	}
	bufferPoolReleaseTimer = nil
	releaseBufferPoolsLocked()
	bufferPoolReleaseMu.Unlock()
}

// ReleaseBufferPools drops the package-level idle caches used by QUIC packets
// and datagrams. It is safe to call at any time; objects currently checked out
// by connections are unaffected. The automatic idle path calls this after the
// last connection ends. Dropped objects are reclaimed by a future GC.
func ReleaseBufferPools() {
	bufferPoolReleaseMu.Lock()
	releaseBufferPoolsLocked()
	bufferPoolReleaseMu.Unlock()
}

func releaseBufferPoolsLocked() {
	if packetBufferPoolsReady.Load() {
		bufferPool.clear()
		largeBufferPool.clear()
	}
	if datagramBufPoolReady.Load() {
		datagramBufPool.clear()
	}
}
