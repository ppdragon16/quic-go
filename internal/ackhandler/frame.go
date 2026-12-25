package ackhandler

import (
	"github.com/daeuniverse/quic-go/internal/wire"
)

// FrameHandler handles the acknowledgement and the loss of a frame.
type FrameHandler interface {
	OnAcked(wire.Frame)
	OnLost(wire.Frame)
}

// StreamFrameBatchAckHandler is an optional interface implemented by stream
// frame handlers that can coalesce consecutive acknowledgements for the same
// stream under a single lock acquisition.
type StreamFrameBatchAckHandler interface {
	OnAckedBatch(count int)
}

type Frame struct {
	Frame   wire.Frame // nil if the frame has already been acknowledged in another packet
	Handler FrameHandler
}

type StreamFrame struct {
	Frame   *wire.StreamFrame
	Handler FrameHandler
}
