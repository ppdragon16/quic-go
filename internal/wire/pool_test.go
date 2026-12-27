package wire

import (
	"runtime"
	"testing"
)

func TestGetAndPutStreamFrames(t *testing.T) {
	f := GetStreamFrame()
	putStreamFrame(f)
}

func TestPuttingStreamFrameWithExternalData(t *testing.T) {
	f := GetStreamFrame()
	f.Data = []byte("foobar")
	putStreamFrame(f)
	// No assertion needed — just checking it doesn't panic
}

func TestPuttingNonPooledStreamFrame(t *testing.T) {
	f := &StreamFrame{Data: []byte("foobar")}
	putStreamFrame(f)
	// No assertion needed — just checking it doesn't panic
}

// The shared frame pool must survive a GC: sync.Pool was cleared at every
// cycle, which forced the hot path to re-allocate frames (the very churn this
// pool exists to avoid).
func TestFramePoolSurvivesGC(t *testing.T) {
	f := GetStreamFrame()
	putStreamFrame(f)

	runtime.GC()
	runtime.GC()

	if got := GetStreamFrame(); got != f {
		t.Fatalf("frame pool did not survive GC: got %p, want the recycled %p", got, f)
	}
}

func TestTrimPoolsReclaimsBurst(t *testing.T) {
	sfs := make([]*StreamFrame, framePoolMax)
	dfs := make([]*DatagramFrame, framePoolMax)
	for i := range framePoolMax {
		sfs[i] = &StreamFrame{}
		dfs[i] = &DatagramFrame{}
	}
	streamFramePool.PutBatch(sfs)
	datagramFramePool.PutBatch(dfs)

	beforeSF := streamFramePool.Len()
	beforeDF := datagramFramePool.Len()
	TrimPools()
	TrimPools()
	if afterSF := streamFramePool.Len(); afterSF >= beforeSF {
		t.Fatalf("expected streamFramePool to trim: before=%d after=%d", beforeSF, afterSF)
	}
	if afterDF := datagramFramePool.Len(); afterDF >= beforeDF {
		t.Fatalf("expected datagramFramePool to trim: before=%d after=%d", beforeDF, afterDF)
	}
	sf := GetStreamFrame()
	putStreamFrame(sf)
	df := GetDatagramFrame()
	PutDatagramFrame(df)
}
