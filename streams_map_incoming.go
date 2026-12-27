package quic

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/quic-go/internal/protocol"
	"github.com/daeuniverse/quic-go/internal/qerr"
	"github.com/daeuniverse/quic-go/internal/wire"
)

type incomingStream interface {
	closeForShutdown(error)
}

// When a stream is deleted before it was accepted, we can't delete it from the map immediately.
// We need to wait until the application accepts it, and delete it then.
type incomingStreamEntry[T incomingStream] struct {
	stream       T
	shouldDelete bool
}

type incomingStreamsMap[T incomingStream] struct {
	mutex         sync.RWMutex
	newStreamChan chan struct{}

	streamType protocol.StreamType
	streams    map[protocol.StreamNum]incomingStreamEntry[T]
	deleteGen  atomic.Uint64
	// Single-goroutine (connection run loop) direct-mapped lookup cache.
	cacheGen    uint64
	lookupCache [8]struct {
		num    protocol.StreamNum
		stream T
		valid  bool
	}

	nextStreamToAccept protocol.StreamNum // the next stream that will be returned by AcceptStream()
	nextStreamToOpen   protocol.StreamNum // the highest stream that the peer opened
	maxStream          protocol.StreamNum // the highest stream that the peer is allowed to open
	maxNumStreams      uint64             // maximum number of streams

	newStream        func(protocol.StreamNum) T
	queueMaxStreamID func(*wire.MaxStreamsFrame)

	closeErr error
}

func newIncomingStreamsMap[T incomingStream](
	streamType protocol.StreamType,
	newStream func(protocol.StreamNum) T,
	maxStreams uint64,
	queueControlFrame func(wire.Frame),
) *incomingStreamsMap[T] {
	return &incomingStreamsMap[T]{
		newStreamChan:      make(chan struct{}, 1),
		streamType:         streamType,
		streams:            make(map[protocol.StreamNum]incomingStreamEntry[T]),
		maxStream:          protocol.StreamNum(maxStreams),
		maxNumStreams:      maxStreams,
		newStream:          newStream,
		nextStreamToOpen:   1,
		nextStreamToAccept: 1,
		queueMaxStreamID:   func(f *wire.MaxStreamsFrame) { queueControlFrame(f) },
	}
}

func (m *incomingStreamsMap[T]) AcceptStream(ctx context.Context) (T, error) {
	m.mutex.Lock()

	var num protocol.StreamNum
	var entry incomingStreamEntry[T]
	for {
		num = m.nextStreamToAccept
		if m.closeErr != nil {
			m.mutex.Unlock()
			return *new(T), m.closeErr
		}
		var ok bool
		entry, ok = m.streams[num]
		if ok {
			break
		}
		m.mutex.Unlock()
		select {
		case <-ctx.Done():
			return *new(T), ctx.Err()
		case <-m.newStreamChan:
		}
		m.mutex.Lock()
	}
	m.nextStreamToAccept++
	// If this stream was completed before being accepted, we can delete it now.
	if entry.shouldDelete {
		if err := m.deleteStream(num); err != nil {
			m.mutex.Unlock()
			return *new(T), err
		}
	}
	// If another stream is already queued to be accepted, wake up any concurrent
	// AcceptStream caller waiting on newStreamChan.
	if m.closeErr == nil {
		if _, hasNext := m.streams[m.nextStreamToAccept]; hasNext {
			select {
			case m.newStreamChan <- struct{}{}:
			default:
			}
		}
	}
	m.mutex.Unlock()
	return entry.stream, nil
}

func (m *incomingStreamsMap[T]) GetOrOpenStream(num protocol.StreamNum) (T, error) {
	gen := m.deleteGen.Load()
	if gen == m.cacheGen {
		if slot := &m.lookupCache[num&7]; slot.valid && slot.num == num {
			return slot.stream, nil
		}
	}
	m.mutex.RLock()
	if num > m.maxStream {
		m.mutex.RUnlock()
		return *new(T), streamError{
			message: "peer tried to open stream %d (current limit: %d)",
			nums:    []protocol.StreamNum{num, m.maxStream},
			errCode: qerr.StreamLimitError,
		}
	}
	// if the num is smaller than the highest we accepted
	// * this stream exists in the map, and we can return it, or
	// * this stream was already closed, then we can return the nil
	if num < m.nextStreamToOpen {
		var s T
		// If the stream was already queued for deletion, and is just waiting to be accepted, don't return it.
		entry, ok := m.streams[num]
		cacheable := ok && !entry.shouldDelete
		if cacheable {
			s = entry.stream
		}
		genAtLookup := m.deleteGen.Load()
		m.mutex.RUnlock()
		if cacheable {
			if genAtLookup == m.cacheGen {
				m.lookupCache[num&7] = struct {
					num    protocol.StreamNum
					stream T
					valid  bool
				}{num: num, stream: s, valid: true}
			} else if m.deleteGen.Load() == genAtLookup {
				clear(m.lookupCache[:])
				m.cacheGen = genAtLookup
				m.lookupCache[num&7] = struct {
					num    protocol.StreamNum
					stream T
					valid  bool
				}{num: num, stream: s, valid: true}
			}
		}
		return s, nil
	}
	m.mutex.RUnlock()

	m.mutex.Lock()
	if m.closeErr != nil {
		m.mutex.Unlock()
		return *new(T), m.closeErr
	}
	// no need to check the two error conditions from above again
	// * maxStream can only increase, so if the id was valid before, it definitely is valid now
	// * highestStream is only modified by this function
	opened := false
	for newNum := m.nextStreamToOpen; newNum <= num; newNum++ {
		m.streams[newNum] = incomingStreamEntry[T]{stream: m.newStream(newNum)}
		opened = true
	}
	if opened {
		select {
		case m.newStreamChan <- struct{}{}:
		default:
		}
	}
	m.nextStreamToOpen = num + 1
	entry := m.streams[num]
	genAtLookup := m.deleteGen.Load()
	m.mutex.Unlock()
	if genAtLookup == m.cacheGen {
		m.lookupCache[num&7] = struct {
			num    protocol.StreamNum
			stream T
			valid  bool
		}{num: num, stream: entry.stream, valid: true}
	} else if m.deleteGen.Load() == genAtLookup {
		clear(m.lookupCache[:])
		m.cacheGen = genAtLookup
		m.lookupCache[num&7] = struct {
			num    protocol.StreamNum
			stream T
			valid  bool
		}{num: num, stream: entry.stream, valid: true}
	}
	return entry.stream, nil
}

func (m *incomingStreamsMap[T]) DeleteStream(num protocol.StreamNum) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	return m.deleteStream(num)
}

func (m *incomingStreamsMap[T]) deleteStream(num protocol.StreamNum) error {
	entry, ok := m.streams[num]
	if !ok {
		return streamError{
			message: "tried to delete unknown incoming stream %d",
			nums:    []protocol.StreamNum{num},
		}
	}

	// Don't delete this stream yet, if it was not yet accepted.
	// Just mark it shouldDelete so it is deleted as soon as it gets accepted.
	if num >= m.nextStreamToAccept {
		if entry.shouldDelete {
			return streamError{
				message: "tried to delete incoming stream %d multiple times",
				nums:    []protocol.StreamNum{num},
			}
		}
		entry.shouldDelete = true
		m.streams[num] = entry // can't assign to struct in map, so we need to reassign
		m.deleteGen.Add(1)
		return nil
	}

	delete(m.streams, num)
	m.deleteGen.Add(1)
	// queue a MAX_STREAM_ID frame, giving the peer the option to open a new stream
	if m.maxNumStreams > uint64(len(m.streams)) {
		maxStream := m.nextStreamToOpen + protocol.StreamNum(m.maxNumStreams-uint64(len(m.streams))) - 1
		// Never send a value larger than protocol.MaxStreamCount.
		if maxStream <= protocol.MaxStreamCount {
			m.maxStream = maxStream
			m.queueMaxStreamID(&wire.MaxStreamsFrame{
				Type:         m.streamType,
				MaxStreamNum: m.maxStream,
			})
		}
	}
	return nil
}

func (m *incomingStreamsMap[T]) CloseWithError(err error) {
	m.mutex.Lock()
	if m.closeErr != nil {
		m.mutex.Unlock()
		return
	}
	m.closeErr = err
	m.deleteGen.Add(1)
	for _, entry := range m.streams {
		entry.stream.closeForShutdown(err)
	}
	close(m.newStreamChan)
	m.mutex.Unlock()
}
