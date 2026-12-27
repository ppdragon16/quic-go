package ackhandler

import (
	"runtime"
	"testing"

	"github.com/daeuniverse/quic-go/internal/utils"
	"github.com/daeuniverse/quic-go/internal/wire"
)

// The packet pool must survive a GC: sync.Pool was emptied at every cycle,
// forcing the send path to re-allocate packets afterwards.
func TestPacketPoolSurvivesGC(t *testing.T) {
	p := getPacket()
	p.PacketNumber = 42
	putPacket(p)

	runtime.GC()
	runtime.GC()

	if got := getPacket(); got != p {
		t.Fatalf("packet pool did not survive GC: got %p, want the recycled %p", got, p)
	}
	// getPacket must hand out a zeroed packet.
	if p.PacketNumber != 0 || p.Frames != nil || p.StreamFrames != nil {
		t.Fatalf("getPacket returned a dirty packet: %+v", p)
	}
}

// Frame slices must return to their own pools on putPacket, and the packet
// itself must be reusable.
func TestPutPacketReturnsFrameSlices(t *testing.T) {
	p := getPacket()
	p.Frames = GetFrames()
	p.Frames = append(p.Frames, Frame{})
	p.StreamFrames = GetStreamFrames()
	p.StreamFrames = append(p.StreamFrames, StreamFrame{})
	putPacket(p)

	if p.Frames != nil || p.StreamFrames != nil {
		t.Fatal("putPacket kept frame slice references on the packet")
	}
	// Both slice pools were populated; getting them back must not allocate a
	// new backing array.
	frames := GetFrames()
	if cap(frames) == 0 {
		t.Fatal("frames pool handed out a zero-capacity slice")
	}
	PutFrames(frames)
}

// The packet pool must stay bounded (the generic bound behaviour is covered
// in internal/utils; this pins the packet pool's own wiring).
func TestPacketPoolIsBounded(t *testing.T) {
	p := utils.NewPool(func() *packet { return &packet{} }, packetPoolMax)
	for i := 0; i < packetPoolMax*2; i++ {
		p.Put(&packet{})
	}
	if got := p.Len(); got != packetPoolMax {
		t.Fatalf("pool retained %d packets, want the bound %d", got, packetPoolMax)
	}
	if p.Get() == nil {
		t.Fatal("Get returned nil after over-Put")
	}
}

func TestPutFramesRejectsNilOversizedAndClearsPointers(t *testing.T) {
	// Putting nil or zero-cap slices must not poison the pools.
	for i := 0; i < 16; i++ {
		PutFrames(nil)
		PutFrames([]Frame{})
		PutStreamFrames(nil)
		PutStreamFrames([]StreamFrame{})
	}
	if fs := GetFrames(); cap(fs) == 0 {
		t.Fatal("framesPool returned a cap-0 slice after PutFrames(nil)")
	} else {
		PutFrames(fs)
	}
	if sfs := GetStreamFrames(); cap(sfs) == 0 {
		t.Fatal("streamFramesPool returned a cap-0 slice after PutStreamFrames(nil)")
	} else {
		PutStreamFrames(sfs)
	}

	// Oversized slices must be dropped rather than retained indefinitely.
	bigF := make([]Frame, 0, frameSlicePoolMaxCap+1)
	PutFrames(bigF)
	if got := GetFrames(); cap(got) > frameSlicePoolMaxCap {
		t.Fatalf("framesPool retained oversized slice with cap %d", cap(got))
	} else {
		PutFrames(got)
	}
	bigSF := make([]StreamFrame, 0, frameSlicePoolMaxCap+1)
	PutStreamFrames(bigSF)
	if got := GetStreamFrames(); cap(got) > frameSlicePoolMaxCap {
		t.Fatalf("streamFramesPool retained oversized slice with cap %d", cap(got))
	} else {
		PutStreamFrames(got)
	}

	// Returned slices must have their backing elements zeroed so closed
	// stream/connection graphs are not pinned in the GC-surviving pool.
	fs := GetFrames()
	fs = append(fs, Frame{Frame: &wire.PingFrame{}})
	backingF := fs[:1]
	PutFrames(fs)
	if backingF[0].Frame != nil || backingF[0].Handler != nil {
		t.Fatal("PutFrames retained non-nil element pointers")
	}

	sfs := GetStreamFrames()
	sfs = append(sfs, StreamFrame{Frame: &wire.StreamFrame{}})
	backingSF := sfs[:1]
	PutStreamFrames(sfs)
	if backingSF[0].Frame != nil || backingSF[0].Handler != nil {
		t.Fatal("PutStreamFrames retained non-nil element pointers")
	}
}

func TestTrimPoolsReclaimsBurst(t *testing.T) {
	// Fill packetPool well past its warm floor (~512 total across 8 shards).
	ps := make([]*packet, packetPoolMax)
	for i := range ps {
		ps[i] = &packet{}
	}
	for _, p := range ps {
		packetPool.Put(p)
	}
	fs := make([][]Frame, 1024)
	for i := range fs {
		fs[i] = make([]Frame, 0, frameSlicePoolMinCap)
	}
	for _, f := range fs {
		framesPool.Put(f)
	}
	sfs := make([][]StreamFrame, 1024)
	for i := range sfs {
		sfs[i] = make([]StreamFrame, 0, frameSlicePoolMinCap)
	}
	for _, sf := range sfs {
		streamFramesPool.Put(sf)
	}

	before := packetPool.Len()
	// First sweep arms minLen; second idle sweep trims down toward warm floor.
	TrimPools()
	TrimPools()
	after := packetPool.Len()
	if after >= before {
		t.Fatalf("expected packetPool to trim after two idle sweeps: before=%d after=%d", before, after)
	}
	if p := getPacket(); p == nil {
		t.Fatal("getPacket returned nil after TrimPools")
	} else {
		putPacket(p)
	}
	if f := GetFrames(); cap(f) < frameSlicePoolMinCap {
		t.Fatalf("GetFrames returned cap=%d after TrimPools", cap(f))
	} else {
		PutFrames(f)
	}
	if sf := GetStreamFrames(); cap(sf) < frameSlicePoolMinCap {
		t.Fatalf("GetStreamFrames returned cap=%d after TrimPools", cap(sf))
	} else {
		PutStreamFrames(sf)
	}
}
