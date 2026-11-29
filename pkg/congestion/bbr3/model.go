package bbr3

import (
	"math"
	"time"

	"github.com/daeuniverse/outbound/pkg/congestion/sampler"
	"github.com/olicesx/quic-go/congestion"
)

const (
	infByteCount congestion.ByteCount = math.MaxInt64

	// Core BBRv3 gains per draft-ietf-ccwg-bbr.
	startupPacingGain       = 2.77
	startupCwndGain         = 2.0
	drainPacingGain         = 0.35
	probeBwDownPacingGain   = 0.90
	probeBwCruisePacingGain = 1.0
	probeBwRefillPacingGain = 1.0
	probeBwUpPacingGain     = 1.25
	probeBwCwndGain         = 2.0
	probeBwUpCwndGain       = 2.25
	probeRttCwndGain        = 0.5

	startupGrowthTarget = 1.25
	startupFullBwRounds = 3

	// ECN EWMA constants per draft-ietf-ccwg-bbr.
	ecnGain   = 1.0 / 16.0
	ecnFactor = 1.0 / 3.0
	ecnThresh = 0.5

	// MaxAckHeight window in round-trips.
	ackHeightFilterWindow = sampler.RoundTripCount(10)
	// Keep max bandwidth across the 2 most recent ProbeBW cycles (diff <= 1).
	maxBwFilterCycles = uint64(1)

	// Adaptive non-queuing baseline loss tracking for random-loss links.
	baselineLossEWMAAlpha = 0.35
	baselineLossHeadroom  = 0.02
	baselineLossSlope     = 1.60
	maxAdaptiveLossThresh = 0.25
	maxLossPacingComp     = 0.20
	minBaselineLossActive = 0.015
)

type networkModel struct {
	opts Options

	// Bandwidth model: long-term 2-cycle max filter (bwHi) and short-term lower bound (bwLo).
	maxBandwidth *sampler.WindowedFilter[sampler.Bandwidth, uint64]
	cycleCount   uint64
	bwLo         sampler.Bandwidth
	bwLatest     sampler.Bandwidth

	// In-flight volume model: long-term ceiling (inflightHi) and short-term bound (inflightLo).
	inflightHi         congestion.ByteCount
	inflightLo         congestion.ByteCount
	inflightLatest     congestion.ByteCount
	lastInflightHiLoss float64 // round loss ratio that anchored inflightHi
	lastLowerBoundLoss float64 // round loss ratio that lowered bwLo/inflightLo

	// RTT tracking: 10s min_rtt filter and 5s probe_rtt trigger timestamp.
	minRTT                time.Duration
	minRTTTimestamp       time.Time
	probeRTTMinDelay      time.Duration
	probeRTTMinDelayStamp time.Time
	roundMinRTT           time.Duration

	// Per-round loss and delivery tracking.
	bytesAckedInRound  congestion.ByteCount
	bytesLostInRound   congestion.ByteCount
	lossEventsInRound  uint64
	lostPacketsInRound uint64
	inflightAtLoss     congestion.ByteCount
	lossInRound        bool

	// EWMA of packet loss observed during non-queuing cruise/down rounds.
	baselineLossRate float64

	// ECN ratio EWMA (tracked for diagnostics; acts on bounds only when opts.EnableECN).
	ecnAlpha         float64
	ecnInRound       bool
	ecnMarkedInRound int64
	ecnTotalInRound  int64
}

func newNetworkModel(opts Options) *networkModel {
	return &networkModel{
		opts:         opts,
		maxBandwidth: sampler.NewWindowedFilter[sampler.Bandwidth, uint64](maxBwFilterCycles, sampler.MaxFilter[sampler.Bandwidth]),
		bwLo:         sampler.InfBandwidth,
		inflightHi:   infByteCount,
		inflightLo:   infByteCount,
	}
}

func (m *networkModel) maxBandwidthEstimate() sampler.Bandwidth {
	return m.maxBandwidth.GetBest()
}

func (m *networkModel) bandwidthEstimate() sampler.Bandwidth {
	bw := m.maxBandwidth.GetBest()
	if bw == 0 {
		return 0
	}
	if m.bwLo < bw {
		return m.bwLo
	}
	return bw
}

func (m *networkModel) advanceMaxBandwidthFilter() {
	m.cycleCount++
}

func (m *networkModel) updateLatestDeliverySignals(sample sampler.CongestionEventSample) {
	if sample.SampleMaxBandwidth > m.bwLatest {
		m.bwLatest = sample.SampleMaxBandwidth
	}
	if sample.SampleMaxInflight > m.inflightLatest {
		m.inflightLatest = sample.SampleMaxInflight
	}

	if sample.SampleMaxBandwidth > 0 &&
		(!sample.SampleIsAppLimited || sample.SampleMaxBandwidth > m.maxBandwidth.GetBest()) {
		m.maxBandwidth.Update(sample.SampleMaxBandwidth, m.cycleCount)
	}
}

func (m *networkModel) advanceLatestDeliverySignals(sample sampler.CongestionEventSample) {
	m.bwLatest = sample.SampleMaxBandwidth
	m.inflightLatest = sample.SampleMaxInflight
}

func (m *networkModel) updateMinRTT(now time.Time, sampleRTT time.Duration) (probeRTTExpired bool) {
	if sampleRTT <= 0 || sampleRTT == sampler.InfRTT {
		return false
	}
	if m.roundMinRTT == 0 || sampleRTT < m.roundMinRTT {
		m.roundMinRTT = sampleRTT
	}
	minRTTExpired := m.minRTT != 0 && now.After(m.minRTTTimestamp.Add(m.opts.MinRTTExpiry))
	if minRTTExpired || m.minRTT == 0 || sampleRTT <= m.minRTT {
		m.minRTT = sampleRTT
		m.minRTTTimestamp = now
	}

	probeRTTExpired = m.probeRTTMinDelay != 0 && now.After(m.probeRTTMinDelayStamp.Add(m.opts.ProbeRTTInterval))
	if probeRTTExpired || m.probeRTTMinDelay == 0 || sampleRTT <= m.probeRTTMinDelay {
		m.probeRTTMinDelay = sampleRTT
		m.probeRTTMinDelayStamp = now
	}
	return probeRTTExpired
}

func (m *networkModel) recordAcked(bytesAcked congestion.ByteCount) {
	if bytesAcked > 0 {
		m.bytesAckedInRound += bytesAcked
	}
}

func (m *networkModel) recordLoss(lostCount int, bytesLost, inflightAtSend congestion.ByteCount) {
	if bytesLost <= 0 {
		return
	}
	m.lossInRound = true
	m.lossEventsInRound++
	m.lostPacketsInRound += uint64(lostCount)
	m.bytesLostInRound += bytesLost
	if inflightAtSend > m.inflightAtLoss {
		m.inflightAtLoss = inflightAtSend
	}
}

func (m *networkModel) recordECN(ecn congestion.ECNDelta) {
	if !ecn.Valid {
		return
	}
	total := ecn.ECT0 + ecn.ECT1 + ecn.ECNCE
	if total <= 0 {
		return
	}
	m.ecnTotalInRound += total
	m.ecnMarkedInRound += ecn.ECNCE
	if ecn.ECNCE > 0 {
		m.ecnInRound = true
	}
}

func (m *networkModel) updateECNAlphaOnRoundStart() {
	if m.ecnTotalInRound > 0 {
		ratio := float64(m.ecnMarkedInRound) / float64(m.ecnTotalInRound)
		m.ecnAlpha = (1.0-ecnGain)*m.ecnAlpha + ecnGain*ratio
	}
	m.ecnMarkedInRound = 0
	m.ecnTotalInRound = 0
	m.ecnInRound = false
}

func (m *networkModel) roundLossDenominator(inflightAtSend congestion.ByteCount) congestion.ByteCount {
	if inflightAtSend <= 0 {
		inflightAtSend = m.inflightAtLoss
	}
	return max(inflightAtSend, m.bytesAckedInRound+m.bytesLostInRound)
}

func (m *networkModel) effectiveLossThreshold() float64 {
	thresh := m.opts.LossThreshold
	if m.baselineLossRate >= minBaselineLossActive {
		adaptive := m.baselineLossRate*baselineLossSlope + baselineLossHeadroom
		if adaptive > thresh {
			thresh = adaptive
		}
		if thresh > maxAdaptiveLossThresh {
			thresh = maxAdaptiveLossThresh
		}
	}
	return thresh
}

// updateBaselineLoss tracks packet loss observed while the path is cruising
// without a standing queue (both roundMinRTT and smoothedRTT near minRTT).
// Queue-overflow loss occurs with elevated RTT and drops near 0% once drained;
// random link loss persists while drained.
func (m *networkModel) updateBaselineLoss(inCleanCruise bool, smoothedRTT time.Duration, minSampleBytes congestion.ByteCount) {
	denom := m.bytesAckedInRound + m.bytesLostInRound
	if denom < minSampleBytes {
		return
	}
	roundLoss := float64(m.bytesLostInRound) / float64(denom)
	if !inCleanCruise {
		// A lossless round in any phase decays a stale random-loss estimate.
		if m.bytesLostInRound == 0 && m.baselineLossRate > 0 {
			m.baselineLossRate *= (1.0 - baselineLossEWMAAlpha)
			if m.baselineLossRate < 0.001 {
				m.baselineLossRate = 0
			}
		}
		return
	}
	if m.minRTT <= 0 || m.roundMinRTT <= 0 {
		return
	}
	// Only classify loss as non-congestion baseline if neither the round minimum
	// nor smoothed RTT indicates a standing queue above minRTT.
	queueSlack := max(m.minRTT/8, 10*time.Millisecond)
	if m.roundMinRTT > m.minRTT+queueSlack {
		return
	}
	if smoothedRTT > 0 && smoothedRTT > m.minRTT+queueSlack {
		return
	}
	m.baselineLossRate = (1.0-baselineLossEWMAAlpha)*m.baselineLossRate + baselineLossEWMAAlpha*roundLoss
	if m.baselineLossRate < 0.001 {
		m.baselineLossRate = 0
	}
}

func (m *networkModel) shouldReleaseStaleInflightHi() bool {
	return m.baselineLossRate >= minBaselineLossActive &&
		m.inflightHi != infByteCount &&
		m.lastInflightHiLoss > 0 &&
		m.lastInflightHiLoss <= m.effectiveLossThreshold()
}

func (m *networkModel) shouldReleaseStaleLowerBounds() bool {
	return m.baselineLossRate >= minBaselineLossActive &&
		(m.bwLo != sampler.InfBandwidth || m.inflightLo != infByteCount) &&
		m.lastLowerBoundLoss > 0 &&
		m.lastLowerBoundLoss <= m.effectiveLossThreshold()
}

// randomLossPacingCompensation returns the multiplier needed so wire pacing
// achieves the target delivered bandwidth despite non-queuing random loss.
func (m *networkModel) randomLossPacingCompensation() float64 {
	if m.baselineLossRate < minBaselineLossActive {
		return 1.0
	}
	loss := min(m.baselineLossRate, maxLossPacingComp)
	return 1.0 / (1.0 - loss)
}

func (m *networkModel) roundLossRatio(inflightAtSend congestion.ByteCount) float64 {
	denom := m.roundLossDenominator(inflightAtSend)
	if denom <= 0 || m.bytesLostInRound <= 0 {
		return 0
	}
	return float64(m.bytesLostInRound) / float64(denom)
}

func (m *networkModel) isInflightTooHigh(inflightAtSend congestion.ByteCount) bool {
	if m.roundLossRatio(inflightAtSend) > m.effectiveLossThreshold() {
		return true
	}
	if m.opts.EnableECN && m.ecnTotalInRound > 0 {
		if float64(m.ecnMarkedInRound)/float64(m.ecnTotalInRound) >= ecnThresh {
			return true
		}
	}
	return false
}

func (m *networkModel) shouldExitStartupDueToLoss(inflightAtSend congestion.ByteCount) bool {
	if m.bytesLostInRound == 0 {
		return false
	}
	lossRatio := m.roundLossRatio(inflightAtSend)
	return m.lossEventsInRound >= m.opts.StartupFullLossCount && lossRatio > m.effectiveLossThreshold()
}

func (m *networkModel) adaptLowerBoundsFromCongestion(cwnd, minCwnd congestion.ByteCount) {
	if !m.lossInRound && !(m.opts.EnableECN && m.ecnInRound) {
		return
	}
	beta := m.opts.Beta
	if !m.lossInRound && m.opts.EnableECN && m.ecnInRound {
		beta = max(m.opts.Beta, 1.0-m.ecnAlpha*ecnFactor)
	}

	if m.bwLo == sampler.InfBandwidth {
		m.bwLo = m.maxBandwidthEstimate()
	}
	if m.bwLo > 0 && m.bwLo != sampler.InfBandwidth {
		scaledBw := sampler.Bandwidth(beta * float64(m.bwLo))
		m.bwLo = max(m.bwLatest, scaledBw)
	}

	if m.inflightLo == infByteCount {
		m.inflightLo = cwnd
	}
	if m.inflightLo > 0 && m.inflightLo != infByteCount {
		scaledInflight := congestion.ByteCount(beta * float64(m.inflightLo))
		m.inflightLo = max(minCwnd, max(m.inflightLatest, scaledInflight))
	}
}

func (m *networkModel) resetLowerBounds() {
	m.bwLo = sampler.InfBandwidth
	m.inflightLo = infByteCount
	m.lastLowerBoundLoss = 0
}

func (m *networkModel) resetRoundTracking() {
	m.bytesAckedInRound = 0
	m.bytesLostInRound = 0
	m.lossEventsInRound = 0
	m.lostPacketsInRound = 0
	m.inflightAtLoss = 0
	m.lossInRound = false
	m.roundMinRTT = 0
}

func (m *networkModel) inflightWithHeadroom(minCwnd congestion.ByteCount) congestion.ByteCount {
	if m.inflightHi == infByteCount {
		return infByteCount
	}
	headroom := congestion.ByteCount(m.opts.Headroom * float64(m.inflightHi))
	if headroom < minCwnd/4 {
		headroom = minCwnd / 4
	}
	if m.inflightHi <= headroom {
		return minCwnd
	}
	return max(minCwnd, m.inflightHi-headroom)
}

func (m *networkModel) bdp(rtt time.Duration, gain float64) congestion.ByteCount {
	bw := m.bandwidthEstimate()
	if bw == 0 || rtt <= 0 {
		return 0
	}
	return congestion.ByteCount(gain * float64(sampler.BDPFromRTTAndBandwidth(rtt, bw)))
}
