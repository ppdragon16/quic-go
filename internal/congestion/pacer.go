package congestion

import (
	"math"
	"time"

	"github.com/daeuniverse/quic-go/internal/protocol"
)

const maxBurstSizePackets = 10

// The pacer implements a token bucket pacing algorithm.
type pacer struct {
	budgetAtLastSent  protocol.ByteCount
	maxDatagramSize   protocol.ByteCount
	lastSentTime      time.Time
	adjustedBandwidth func() uint64 // in bytes/s
}

func newPacer(getBandwidth func() Bandwidth, maxDatagramSize protocol.ByteCount) *pacer {
	p := &pacer{
		maxDatagramSize: maxDatagramSize,
		adjustedBandwidth: func() uint64 {
			// Bandwidth is in bits/s. We need the value in bytes/s.
			bw := uint64(getBandwidth() / BytesPerSecond)
			// Use a slightly higher value than the actual measured bandwidth.
			// RTT variations then won't result in under-utilization of the congestion window.
			// Ultimately, this will result in sending packets as acknowledgments are received rather than when timers fire,
			// provided the congestion window is fully utilized and acknowledgments arrive at regular intervals.
			return bw * 5 / 4
		},
	}
	p.budgetAtLastSent = p.maxBurstSize()
	return p
}

func (p *pacer) SentPacket(sendTime time.Time, size protocol.ByteCount) {
	var budget protocol.ByteCount
	if !p.lastSentTime.IsZero() && sendTime.Equal(p.lastSentTime) {
		budget = p.budgetAtLastSent
	} else {
		budget = p.Budget(sendTime)
		p.lastSentTime = sendTime
	}
	if size >= budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
}

func (p *pacer) Budget(now time.Time) protocol.ByteCount {
	if p.lastSentTime.IsZero() {
		return p.maxBurstSizeWithBW(p.adjustedBandwidth())
	}
	delta := now.Sub(p.lastSentTime)
	if delta <= 0 {
		if p.budgetAtLastSent <= maxBurstSizePackets*p.maxDatagramSize {
			return p.budgetAtLastSent
		}
		return min(p.maxBurstSizeWithBW(p.adjustedBandwidth()), p.budgetAtLastSent)
	}
	bw := p.adjustedBandwidth()
	added := p.timeScaledBandwidthWithBW(bw, uint64(delta.Nanoseconds()))
	budget := p.budgetAtLastSent + added
	if added > 0 && budget < p.budgetAtLastSent {
		budget = protocol.MaxByteCount
	}
	return min(p.maxBurstSizeWithBW(bw), budget)
}

func (p *pacer) maxBurstSize() protocol.ByteCount {
	return p.maxBurstSizeWithBW(p.adjustedBandwidth())
}

func (p *pacer) maxBurstSizeWithBW(bw uint64) protocol.ByteCount {
	return max(
		p.timeScaledBandwidthWithBW(bw, uint64((protocol.MinPacingDelay+protocol.TimerGranularity).Nanoseconds())),
		maxBurstSizePackets*p.maxDatagramSize,
	)
}

// timeScaledBandwidthWithBW calculates the number of bytes that may be sent within
// a given time interval (ns nanoseconds), based on the adjusted bandwidth estimate bw.
// It caps the scaled value to the maximum allowed burst and handles overflows.
func (p *pacer) timeScaledBandwidthWithBW(bw, ns uint64) protocol.ByteCount {
	if bw == 0 {
		return 0
	}
	const nsPerSecond = 1e9
	if ns > math.MaxUint64/bw {
		return maxBurstSizePackets * p.maxDatagramSize
	}
	return protocol.ByteCount(bw * ns / nsPerSecond)
}

// TimeUntilSend returns when the next packet should be sent.
// It returns the zero value of time.Time if a packet can be sent immediately.
func (p *pacer) TimeUntilSend() time.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return time.Time{}
	}
	diff := 1e9 * uint64(p.maxDatagramSize-p.budgetAtLastSent)
	bw := p.adjustedBandwidth()
	if bw == 0 {
		return p.lastSentTime.Add(protocol.MinPacingDelay)
	}
	// We might need to round up this value.
	// Otherwise, we might have a budget (slightly) smaller than the datagram size when the timer expires.
	d := diff / bw
	// this is effectively a math.Ceil, but using only integer math
	if diff%bw > 0 {
		d++
	}
	return p.lastSentTime.Add(max(protocol.MinPacingDelay, time.Duration(d)*time.Nanosecond))
}

func (p *pacer) SetMaxDatagramSize(s protocol.ByteCount) {
	p.maxDatagramSize = s
}
