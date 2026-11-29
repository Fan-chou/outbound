package bbr

import (
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pkg/congestion/sampler"
	"github.com/olicesx/quic-go/congestion"
)

type fixedRTT struct {
	rtt time.Duration
}

func (r fixedRTT) MinRTT() time.Duration                  { return r.rtt }
func (r fixedRTT) LatestRTT() time.Duration               { return r.rtt }
func (r fixedRTT) SmoothedRTT() time.Duration             { return r.rtt }
func (r fixedRTT) MeanDeviation() time.Duration           { return 0 }
func (r fixedRTT) MaxAckDelay() time.Duration             { return 0 }
func (r fixedRTT) PTO(bool) time.Duration                 { return time.Second }
func (r fixedRTT) UpdateRTT(time.Duration, time.Duration) {}
func (r fixedRTT) SetMaxAckDelay(time.Duration)           {}
func (r fixedRTT) SetInitialRTT(time.Duration)            {}

func TestProbeRTTWindowTracksMeasuredBDP(t *testing.T) {
	b := NewBbrSender(DefaultClock{}, 1200)
	b.minRtt = 160 * time.Millisecond
	b.maxBandwidth.Update(sampler.Bandwidth(250000)*sampler.BytesPerSecond, 1)
	b.congestionWindow = 80000
	b.mode = bbrModeProbeRtt
	if got := b.GetCongestionWindow(); got != 20000 {
		t.Fatalf("probe cwnd=%d, want half measured BDP (20000)", got)
	}
	if b.CanSend(20000) {
		t.Fatal("probe allowed sending at its window limit")
	}
	if !b.CanSend(19999) {
		t.Fatal("probe blocked below its window limit")
	}
	now := time.Now()
	b.bytesInFlight = 19500
	b.maybeEnterOrExitProbeRtt(now, false, false)
	if b.exitProbeRttAt.IsZero() {
		t.Fatal("probe did not arm exit timer after draining")
	}
	b.maybeEnterOrExitProbeRtt(now.Add(probeRttTime+time.Millisecond), true, false)
	if b.mode == bbrModeProbeRtt {
		t.Fatal("probe did not exit after a round and timer")
	}
}

func TestPacerFollowsBandwidthProbeGain(t *testing.T) {
	b := NewBbrSender(DefaultClock{}, 1200)
	b.isAtFullBandwidth = true
	b.congestionWindowGain = 2
	b.maxBandwidth.Update(sampler.Bandwidth(1000000)*sampler.BytesPerSecond, 1)
	for _, tc := range []struct {
		name string
		gain float64
		want congestion.ByteCount
	}{
		{"probe", 1.25, 1250000},
		{"drain", 0.75, 750000},
		{"cruise", 1, 1000000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.pacingGain = tc.gain
			b.calculatePacingRate(0)
			if got := b.bandwidthForPacer(); got != tc.want {
				t.Fatalf("pacer rate=%d bytes/s, want %d for %s", got, tc.want, tc.name)
			}
		})
	}
}

func TestExplicitApplicationLimitedAndQuiescenceRecovery(t *testing.T) {
	b := NewBbrSender(DefaultClock{}, 1200)
	b.SetRTTStatsProvider(fixedRTT{rtt: 160 * time.Millisecond})
	b.SetApplicationLimited(false)
	if !b.explicitApplicationLimited || b.sampler.IsAppLimited() {
		t.Fatal("enabling reports must not mark supply idle")
	}
	now := time.Unix(1, 0)
	// OnPacketSent receives bytesInFlight INCLUDING bytes (quic-go contract).
	b.OnPacketSent(now, 1200, 1, 1200, true)
	if !b.exitingQuiescence {
		t.Fatal("sending from priorInFlight==0 must mark exitingQuiescence")
	}
	b.SetApplicationLimited(true)
	b.OnPacketSent(now.Add(time.Millisecond), 2400, 2, 1200, true)
	b.OnPacketSent(now.Add(2*time.Millisecond), 3600, 3, 1200, true)
	b.OnCongestionEventEx(3600, now.Add(160*time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 1200}}, nil)
	if b.sampler.IsAppLimited() {
		t.Fatal("idle boundary did not end after ACK of later data")
	}
	if b.sampler.EndOfAppLimitedPhase() != 1 {
		t.Fatal("idle boundary advanced without a supply notification")
	}
	// Bidirectional MTU update must not panic and must update minCongestionWindow.
	b.SetMaxDatagramSize(1400)
	b.SetMaxDatagramSize(1200)
	if b.minCongestionWindow != 4*1200 {
		t.Fatalf("minCongestionWindow = %d, want %d", b.minCongestionWindow, 4*1200)
	}
}
