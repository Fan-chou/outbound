package sampler

import (
	"math"
	"time"

	"github.com/olicesx/quic-go/congestion"
)

const (
	InfBandwidth Bandwidth = math.MaxUint64
	InfRTT                 = time.Duration(math.MaxInt64)
)

// Bandwidth represents a bit rate in bits per second.
type Bandwidth uint64

const (
	BitsPerSecond  Bandwidth = 1
	BytesPerSecond           = 8 * BitsPerSecond
)

// BandwidthFromDelta calculates bandwidth from bytes delivered over delta.
func BandwidthFromDelta(bytes congestion.ByteCount, delta time.Duration) Bandwidth {
	if bytes <= 0 || delta <= 0 {
		return 0
	}
	return Bandwidth(uint64(bytes)*uint64(time.Second)/uint64(delta)) * BytesPerSecond
}

// BDPFromRTTAndBandwidth computes bytes in flight for an RTT and bandwidth.
func BDPFromRTTAndBandwidth(rtt time.Duration, bandwidth Bandwidth) congestion.ByteCount {
	if rtt <= 0 || bandwidth == 0 {
		return 0
	}
	// Use float64 intermediate to avoid uint64/int64 overflow on high-BDP paths.
	return congestion.ByteCount(float64(rtt) * float64(bandwidth) / float64(BytesPerSecond) / float64(time.Second))
}

// BytesFromBandwidthAndTimeDelta converts a bandwidth and duration into bytes.
func BytesFromBandwidthAndTimeDelta(bandwidth Bandwidth, delta time.Duration) congestion.ByteCount {
	return BDPFromRTTAndBandwidth(delta, bandwidth)
}
