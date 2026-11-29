package pacer

import (
	"math"
	"time"

	"github.com/olicesx/quic-go/congestion"
)

const (
	minBurstPackets = 10
	maxBurstPackets = 32
)

// Pacer implements a token bucket pacing algorithm with bounded micro-bursts.
type Pacer struct {
	budgetAtLastSent congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	lastSentTime     time.Time
	getBandwidth     func() congestion.ByteCount // in bytes/s
}

func NewPacer(initialMaxDatagramSize congestion.ByteCount, getBandwidth func() congestion.ByteCount) *Pacer {
	if initialMaxDatagramSize <= 0 {
		initialMaxDatagramSize = congestion.InitialPacketSizeIPv4
	}
	return &Pacer{
		budgetAtLastSent: minBurstPackets * initialMaxDatagramSize,
		maxDatagramSize:  initialMaxDatagramSize,
		getBandwidth:     getBandwidth,
	}
}

func (p *Pacer) SentPacket(sendTime time.Time, size congestion.ByteCount) {
	budget := p.Budget(sendTime)
	if size > budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
}

func (p *Pacer) Budget(now time.Time) congestion.ByteCount {
	if p.lastSentTime.IsZero() {
		return p.maxBurstSize()
	}
	delta := now.Sub(p.lastSentTime)
	if delta <= 0 {
		return min(p.maxBurstSize(), p.budgetAtLastSent)
	}
	bw := p.getBandwidth()
	if bw <= 0 {
		return min(p.maxBurstSize(), p.budgetAtLastSent)
	}
	// Compute budget gain without int64 overflow on long idle gaps.
	maxBurst := p.maxBurstSize()
	if delta >= time.Second {
		return maxBurst
	}
	gain := (bw * congestion.ByteCount(delta.Nanoseconds())) / 1e9
	budget := p.budgetAtLastSent + gain
	if budget < 0 || budget > maxBurst {
		return maxBurst
	}
	return budget
}

func (p *Pacer) maxBurstSize() congestion.ByteCount {
	minBurst := minBurstPackets * p.maxDatagramSize
	capBurst := maxBurstPackets * p.maxDatagramSize
	bw := p.getBandwidth()
	if bw <= 0 {
		return minBurst
	}
	windowBurst := congestion.ByteCount((congestion.MinPacingDelay + time.Millisecond).Nanoseconds()) * bw / 1e9
	if windowBurst < minBurst {
		return minBurst
	}
	if windowBurst > capBurst {
		return capBurst
	}
	return windowBurst
}

// TimeUntilSend returns when the next packet should be sent.
// It returns the zero value of time.Time if a packet can be sent immediately.
func (p *Pacer) TimeUntilSend() time.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return time.Time{}
	}
	bw := p.getBandwidth()
	if bw <= 0 {
		return p.lastSentTime.Add(congestion.MinPacingDelay)
	}
	delay := time.Duration(math.Ceil(float64(p.maxDatagramSize-p.budgetAtLastSent)*1e9/float64(bw))) * time.Nanosecond
	if delay < congestion.MinPacingDelay {
		delay = congestion.MinPacingDelay
	}
	return p.lastSentTime.Add(delay)
}

func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	if s <= 0 {
		return
	}
	p.maxDatagramSize = s
}
