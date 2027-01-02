//go:build !mozilla

// Adapted from apernet/hysteria. Copyright 2023 Toby. MIT, see LICENSE.
package common

import (
	"math/bits"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const (
	maxBurstPackets               = 10
	maxBurstPacingDelayMultiplier = 4
)

// Pacer implements a token bucket pacing algorithm.
type Pacer struct {
	budgetAtLastSent congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	lastSentTime     monotime.Time
	getBandwidth     func() congestion.ByteCount // in bytes/s
}

func NewPacer(getBandwidth func() congestion.ByteCount) *Pacer {
	p := &Pacer{
		budgetAtLastSent: maxBurstPackets * congestion.InitialPacketSize,
		maxDatagramSize:  congestion.InitialPacketSize,
		getBandwidth:     getBandwidth,
	}
	return p
}

func (p *Pacer) SentPacket(sendTime monotime.Time, size congestion.ByteCount) {
	budget := p.Budget(sendTime)
	if size > budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
}

// credit caps the product before it can wrap after a long idle period.
// Keep the common case small and use full precision at high rates.
func credit(rate congestion.ByteCount, elapsed time.Duration, limit congestion.ByteCount) congestion.ByteCount {
	if rate <= 0 || elapsed <= 0 || limit <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(rate), uint64(elapsed))
	if hi == 0 {
		return min(limit, congestion.ByteCount(lo/1e9))
	}
	if hi >= 1e9 {
		return limit
	}
	q, _ := bits.Div64(hi, lo, 1e9)
	return congestion.ByteCount(min(q, uint64(limit)))
}

func (p *Pacer) Budget(now monotime.Time) congestion.ByteCount {
	rate := max(p.getBandwidth(), 1)
	burst := max(credit(rate, maxBurstPacingDelayMultiplier*congestion.MinPacingDelay, 1<<62-1), maxBurstPackets*p.maxDatagramSize)
	if p.lastSentTime.IsZero() {
		return burst
	}
	current := min(p.budgetAtLastSent, burst)
	return current + credit(rate, now.Sub(p.lastSentTime), burst-current)
}

// TimeUntilSend returns when the next packet should be sent.
// It returns the zero value if a packet can be sent immediately.
func (p *Pacer) TimeUntilSend() monotime.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return 0
	}
	diff := 1e9 * uint64(p.maxDatagramSize-p.budgetAtLastSent)
	bw := uint64(max(p.getBandwidth(), 1))
	// We might need to round up this value.
	// Otherwise, we might have a budget (slightly) smaller than the datagram size when the timer expires.
	d := diff / bw
	// this is effectively a math.Ceil, but using only integer math
	if diff%bw > 0 {
		d++
	}
	return p.lastSentTime.Add(max(congestion.MinPacingDelay, time.Duration(d)*time.Nanosecond))
}

func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	p.maxDatagramSize = s
}
