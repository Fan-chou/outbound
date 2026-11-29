package bbr3

import (
	"time"

	rand "github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pkg/congestion/sampler"
	"github.com/olicesx/quic-go/congestion"
)

type Mode int

const (
	ModeStartup Mode = iota
	ModeDrain
	ModeProbeBW
	ModeProbeRTT
)

func (m Mode) String() string {
	switch m {
	case ModeStartup:
		return "startup"
	case ModeDrain:
		return "drain"
	case ModeProbeBW:
		return "probe_bw"
	case ModeProbeRTT:
		return "probe_rtt"
	default:
		return "unknown"
	}
}

type ProbeBWPhase int

const (
	ProbeBWDown ProbeBWPhase = iota
	ProbeBWCruise
	ProbeBWRefill
	ProbeBWUp
)

func (p ProbeBWPhase) String() string {
	switch p {
	case ProbeBWDown:
		return "down"
	case ProbeBWCruise:
		return "cruise"
	case ProbeBWRefill:
		return "refill"
	case ProbeBWUp:
		return "up"
	default:
		return "unknown"
	}
}

type recoveryState int

const (
	recoveryNotInRecovery recoveryState = iota
	recoveryConservation
	recoveryGrowth
)

func (s *Sender) enterStartup() {
	s.mode = ModeStartup
	s.pacingGain = startupPacingGain
	s.cwndGain = startupCwndGain
}

func (s *Sender) enterDrain() {
	s.mode = ModeDrain
	s.pacingGain = drainPacingGain
	s.cwndGain = startupCwndGain
}

func (s *Sender) enterProbeBWDown(now time.Time, advanceFilter bool) {
	s.mode = ModeProbeBW
	s.probeBWPhase = ProbeBWDown
	s.pacingGain = probeBwDownPacingGain
	s.cwndGain = probeBwCwndGain
	s.cycleStartTime = now
	s.roundsInPhase = 0
	s.roundsSinceProbe = 0
	s.probeWaitDuration = 2*time.Second + time.Duration(rand.Int31n(1000))*time.Millisecond
	if advanceFilter {
		s.model.advanceMaxBandwidthFilter()
	}
}

func (s *Sender) enterProbeBWCruise(now time.Time) {
	s.mode = ModeProbeBW
	s.probeBWPhase = ProbeBWCruise
	s.pacingGain = probeBwCruisePacingGain
	s.cwndGain = probeBwCwndGain
	s.roundsInPhase = 0
	if s.cycleStartTime.IsZero() {
		s.cycleStartTime = now
	}
}

func (s *Sender) enterProbeBWRefill(now time.Time) {
	s.mode = ModeProbeBW
	s.probeBWPhase = ProbeBWRefill
	s.pacingGain = probeBwRefillPacingGain
	s.cwndGain = probeBwCwndGain
	s.roundsInPhase = 0
	s.probeUpRounds = 0
	s.probeUpAcks = 0
	s.probeUpCnt = infByteCount
	s.model.resetLowerBounds()
	s.cycleStartTime = now
}

func (s *Sender) enterProbeBWUp(now time.Time) {
	s.mode = ModeProbeBW
	s.probeBWPhase = ProbeBWUp
	s.pacingGain = probeBwUpPacingGain
	s.cwndGain = probeBwUpCwndGain
	s.roundsInPhase = 0
	s.probeUpRounds = 0
	s.probeUpNoGainRounds = 0
	s.probeUpAcks = 0
	s.bwAtLastProbeUpRound = s.model.maxBandwidthEstimate()
	s.cycleStartTime = now
	s.raiseInflightHiSlope()
}

func (s *Sender) raiseInflightHiSlope() {
	shift := s.probeUpRounds
	if shift > 30 {
		shift = 30
	}
	growthThisRound := congestion.ByteCount(uint64(1)<<shift) * s.maxDatagramSize
	if growthThisRound <= 0 || growthThisRound > s.maxCongestionWindow {
		growthThisRound = s.maxCongestionWindow
	}
	s.probeUpCnt = max(s.congestionWindow/growthThisRound, 1) * s.maxDatagramSize
}

func (s *Sender) probeInflightHiUpward(priorInFlight, bytesAcked congestion.ByteCount) {
	if s.model.inflightHi == infByteCount || bytesAcked <= 0 {
		return
	}
	// Grow inflight_hi when cwnd-limited OR when probing above 1.0*BDP (pacing-limited expansion).
	if priorInFlight+s.maxDatagramSize < s.congestionWindow && priorInFlight < s.targetInflight(1.0) {
		return
	}
	s.probeUpAcks += bytesAcked
	if s.probeUpCnt > 0 && s.probeUpAcks >= s.probeUpCnt {
		delta := (s.probeUpAcks / s.probeUpCnt) * s.maxDatagramSize
		s.probeUpAcks %= s.probeUpCnt
		nextHi := s.model.inflightHi + delta
		if nextHi > s.maxCongestionWindow {
			nextHi = s.maxCongestionWindow
		}
		s.model.inflightHi = nextHi
	}
}

func (s *Sender) checkStartupFullBandwidth(isRoundStart bool, inflightAtSend congestion.ByteCount) {
	if s.isAtFullBandwidth || !isRoundStart {
		return
	}
	if s.model.shouldExitStartupDueToLoss(inflightAtSend) {
		s.isAtFullBandwidth = true
		s.model.inflightHi = max(s.minCongestionWindow, max(s.targetInflight(1.0), s.model.inflightLatest))
		s.model.lastInflightHiLoss = s.model.roundLossRatio(inflightAtSend)
		return
	}
	if s.lastSampleIsAppLimited {
		return
	}
	bw := s.model.maxBandwidthEstimate()
	target := sampler.Bandwidth(float64(s.bandwidthAtLastRound) * startupGrowthTarget)
	if bw >= target && bw > 0 {
		s.bandwidthAtLastRound = bw
		s.roundsWithoutBwGain = 0
		s.sampler.ResetMaxAckHeightTracker(0, s.roundTripCount)
		return
	}
	s.roundsWithoutBwGain++
	if s.roundsWithoutBwGain >= startupFullBwRounds {
		s.isAtFullBandwidth = true
	}
}

func (s *Sender) maybeExitStartupOrDrain(now time.Time) {
	if s.mode == ModeStartup && s.isAtFullBandwidth {
		s.enterDrain()
	}
	if s.mode == ModeDrain && s.bytesInFlight <= s.targetInflight(1.0) {
		s.enterProbeBWDown(now, false)
	}
}

func (s *Sender) isTimeToProbeBW(now time.Time) bool {
	if s.lastSampleIsAppLimited && s.bytesInFlight < s.targetInflight(0.5) {
		return false
	}
	if !s.cycleStartTime.IsZero() && now.Sub(s.cycleStartTime) >= s.probeWaitDuration {
		return true
	}
	// Reno-coexistence round cap per draft-ietf-ccwg-bbr: min(63, max(2, bdp_packets)).
	bdpPackets := uint64(s.targetInflight(1.0) / max(s.maxDatagramSize, 1))
	maxRounds := bdpPackets
	if maxRounds < 2 {
		maxRounds = 2
	}
	if maxRounds > 63 {
		maxRounds = 63
	}
	return s.roundsSinceProbe >= maxRounds
}

func (s *Sender) updateProbeBW(now time.Time, priorInFlight, bytesAcked, inflightAtSend congestion.ByteCount, sampleRTT time.Duration, isRoundStart bool) {
	if isRoundStart {
		s.roundsInPhase++
		s.roundsSinceProbe++
		inCleanCruise := s.probeBWPhase == ProbeBWCruise && s.roundsInPhase >= 2
		var srtt time.Duration
		if s.rttStats != nil {
			srtt = s.rttStats.SmoothedRTT()
		}
		s.model.updateBaselineLoss(inCleanCruise, srtt, 4*s.maxDatagramSize)
	}

	tooHigh := s.model.isInflightTooHigh(inflightAtSend)

	switch s.probeBWPhase {
	case ProbeBWDown:
		if isRoundStart && tooHigh {
			s.model.lastLowerBoundLoss = s.model.roundLossRatio(inflightAtSend)
			s.model.adaptLowerBoundsFromCongestion(s.congestionWindow, s.minCongestionWindow)
		}
		if s.isTimeToProbeBW(now) {
			s.enterProbeBWRefill(now)
			return
		}
		if s.roundsInPhase >= 1 && (s.bytesInFlight <= s.targetInflight(1.0) || s.bytesInFlight <= s.model.inflightWithHeadroom(s.minCongestionWindow)) {
			s.enterProbeBWCruise(now)
		}

	case ProbeBWCruise:
		if isRoundStart && s.model.shouldReleaseStaleInflightHi() {
			s.model.inflightHi = infByteCount
			s.model.lastInflightHiLoss = 0
			s.enterProbeBWRefill(now)
			return
		}
		if isRoundStart && s.model.shouldReleaseStaleLowerBounds() {
			s.model.resetLowerBounds()
		}
		if isRoundStart && tooHigh {
			s.model.lastLowerBoundLoss = s.model.roundLossRatio(inflightAtSend)
			s.model.adaptLowerBoundsFromCongestion(s.congestionWindow, s.minCongestionWindow)
		}
		if s.isTimeToProbeBW(now) {
			s.enterProbeBWRefill(now)
		}

	case ProbeBWRefill:
		if s.roundsInPhase >= 1 {
			s.enterProbeBWUp(now)
		}

	case ProbeBWUp:
		if tooHigh {
			s.handleInflightTooHigh(now, inflightAtSend)
			return
		}
		bwGrew := false
		if isRoundStart {
			curBw := s.model.maxBandwidthEstimate()
			if s.bwAtLastProbeUpRound > 0 && float64(curBw) >= float64(s.bwAtLastProbeUpRound)*1.12 {
				bwGrew = true
				s.probeUpNoGainRounds = 0
				s.bwAtLastProbeUpRound = curBw
				s.cycleStartTime = now
			} else if s.bwAtLastProbeUpRound == 0 && curBw > 0 {
				s.probeUpNoGainRounds = 0
				s.bwAtLastProbeUpRound = curBw
			} else {
				s.probeUpNoGainRounds++
			}
			s.probeUpRounds++
			s.raiseInflightHiSlope()
		}
		s.probeInflightHiUpward(priorInFlight, bytesAcked)

		elapsed := now.Sub(s.cycleStartTime)
		minRTT := s.getMinRTT()
		// When inflight_hi is capped from an earlier bottleneck, or on an active
		// random-loss link where binomial noise can stall a single round, require
		// RTT queue growth (or 2 no-gain rounds on random-loss) before exiting.
		queueBuilt := s.model.inflightHi == infByteCount && s.model.baselineLossRate < minBaselineLossActive
		if !queueBuilt && sampleRTT > 0 && sampleRTT != sampler.InfRTT {
			ackDelayPad := 25 * time.Millisecond
			if s.rttStats != nil && s.rttStats.MaxAckDelay() > 0 {
				ackDelayPad = s.rttStats.MaxAckDelay()
			}
			queueBuilt = sampleRTT > minRTT+max(minRTT/4, ackDelayPad)
		}
		if !queueBuilt && s.model.inflightHi == infByteCount && s.model.baselineLossRate >= minBaselineLossActive && s.probeUpNoGainRounds >= 2 {
			queueBuilt = true
		}
		if !bwGrew && elapsed >= minRTT && s.roundsInPhase >= 1 {
			trulyAppLimited := s.lastSampleIsAppLimited &&
				priorInFlight < s.targetInflight(0.75) &&
				priorInFlight+2*s.maxDatagramSize < s.congestionWindow
			if trulyAppLimited ||
				(queueBuilt && priorInFlight >= s.targetInflight(1.25) && float64(s.model.maxBandwidthEstimate()) < float64(s.bwAtLastProbeUpRound)*1.12) {
				s.enterProbeBWDown(now, true)
			}
		}
	}
}

func (s *Sender) handleInflightTooHigh(now time.Time, inflightAtSend congestion.ByteCount) {
	if inflightAtSend <= 0 {
		inflightAtSend = max(s.bytesInFlight+s.model.bytesLostInRound, s.congestionWindow)
	}
	safeInflight := congestion.ByteCount(s.opts.Beta * float64(inflightAtSend))
	s.model.inflightHi = max(s.minCongestionWindow, max(s.model.inflightLatest, safeInflight))
	if ratio := s.model.roundLossRatio(inflightAtSend); ratio > s.model.effectiveLossThreshold() {
		s.model.lastInflightHiLoss = ratio
	} else {
		s.model.lastInflightHiLoss = 0
	}
	s.model.adaptLowerBoundsFromCongestion(s.congestionWindow, s.minCongestionWindow)
	s.enterProbeBWDown(now, true)
}

func (s *Sender) maybeEnterOrExitProbeRTT(now time.Time, isRoundStart, probeRTTExpired bool) {
	if probeRTTExpired && !s.exitingQuiescence && s.mode != ModeProbeRTT {
		s.mode = ModeProbeRTT
		s.pacingGain = 1.0
		s.cwndGain = probeRttCwndGain
		s.exitProbeRTTAt = time.Time{}
		s.probeRTTRoundPassed = false
	}

	if s.mode == ModeProbeRTT {
		s.sampler.OnAppLimited()
		if s.exitProbeRTTAt.IsZero() {
			if s.bytesInFlight <= s.probeRTTCongestionWindow()+s.maxDatagramSize {
				s.exitProbeRTTAt = now.Add(s.opts.ProbeRTTDuration)
				s.probeRTTRoundPassed = false
			}
		} else {
			if isRoundStart {
				s.probeRTTRoundPassed = true
			}
			if !now.Before(s.exitProbeRTTAt) && s.probeRTTRoundPassed {
				s.model.probeRTTMinDelayStamp = now
				s.model.minRTTTimestamp = now
				s.model.resetLowerBounds()
				if !s.isAtFullBandwidth {
					s.enterStartup()
				} else {
					s.enterProbeBWDown(now, false)
				}
			}
		}
	}

	s.exitingQuiescence = false
}
