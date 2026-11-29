package bbr3

import (
	"time"

	"github.com/daeuniverse/outbound/pkg/congestion/pacer"
	"github.com/daeuniverse/outbound/pkg/congestion/sampler"
	"github.com/olicesx/quic-go/congestion"
)

const (
	initialCongestionWindowPackets = 32
	minCongestionWindowPackets     = 4
	maxBbrBurstPackets             = 3
)

// Sender implements the BBRv3 congestion control algorithm.
type Sender struct {
	opts     Options
	rttStats congestion.RTTStatsProvider
	clock    sampler.Clock
	pacer    *pacer.Pacer
	sampler  *sampler.BandwidthSampler
	model    *networkModel

	mode         Mode
	probeBWPhase ProbeBWPhase

	roundTripCount      sampler.RoundTripCount
	lastSentPacket      congestion.PacketNumber
	currentRoundTripEnd congestion.PacketNumber

	congestionWindow        congestion.ByteCount
	initialCongestionWindow congestion.ByteCount
	maxCongestionWindow     congestion.ByteCount
	minCongestionWindow     congestion.ByteCount

	pacingRate sampler.Bandwidth
	pacingGain float64
	cwndGain   float64

	isAtFullBandwidth    bool
	roundsWithoutBwGain  int
	bandwidthAtLastRound sampler.Bandwidth

	cycleStartTime       time.Time
	probeWaitDuration    time.Duration
	roundsInPhase        uint64
	roundsSinceProbe     uint64
	probeUpRounds        uint64
	probeUpNoGainRounds  uint64
	probeUpAcks          congestion.ByteCount
	probeUpCnt           congestion.ByteCount
	bwAtLastProbeUpRound sampler.Bandwidth

	exitingQuiescence   bool
	exitProbeRTTAt      time.Time
	probeRTTRoundPassed bool

	lastSampleIsAppLimited     bool
	explicitApplicationLimited bool

	recoveryState  recoveryState
	endRecoveryAt  congestion.PacketNumber
	recoveryWindow congestion.ByteCount

	maxDatagramSize congestion.ByteCount
	bytesInFlight   congestion.ByteCount
}

var (
	_ congestion.CongestionControl            = &Sender{}
	_ congestion.PacketSentDetailObserver     = &Sender{}
	_ congestion.DetailedCongestionObserver   = &Sender{}
	_ congestion.PacketNeuterObserver         = &Sender{}
	_ congestion.ApplicationLimitedController = &Sender{}
)

func NewSender(clock sampler.Clock, initialMaxDatagramSize congestion.ByteCount, opts ...Options) *Sender {
	if clock == nil {
		clock = sampler.DefaultClock{}
	}
	if initialMaxDatagramSize <= 0 {
		initialMaxDatagramSize = congestion.InitialPacketSizeIPv4
	}
	var cfg Options
	if len(opts) > 0 {
		cfg = opts[0].withDefaults()
	} else {
		cfg = DefaultOptions()
	}

	bwSampler := sampler.NewBandwidthSampler(ackHeightFilterWindow)
	bwSampler.EnableOverestimateAvoidance()
	bwSampler.SetStartNewAggregationEpochAfterFullRound(true)
	bwSampler.SetReduceExtraAckedOnBandwidthIncrease(true)
	bwSampler.SetLimitMaxAckHeightTrackerBySendRate(true)

	initialCwnd := initialCongestionWindowPackets * initialMaxDatagramSize
	maxCwnd := congestion.MaxCongestionWindowPackets * initialMaxDatagramSize
	minCwnd := minCongestionWindowPackets * initialMaxDatagramSize

	s := &Sender{
		opts:                    cfg,
		clock:                   clock,
		sampler:                 bwSampler,
		model:                   newNetworkModel(cfg),
		lastSentPacket:          congestion.InvalidPacketNumber,
		currentRoundTripEnd:     congestion.InvalidPacketNumber,
		congestionWindow:        initialCwnd,
		initialCongestionWindow: initialCwnd,
		maxCongestionWindow:     maxCwnd,
		minCongestionWindow:     minCwnd,
		endRecoveryAt:           congestion.InvalidPacketNumber,
		recoveryWindow:          maxCwnd,
		maxDatagramSize:         initialMaxDatagramSize,
		probeUpCnt:              infByteCount,
	}
	s.pacer = pacer.NewPacer(initialMaxDatagramSize, s.bandwidthForPacer)
	s.enterStartup()
	return s
}

func (s *Sender) SetRTTStatsProvider(provider congestion.RTTStatsProvider) {
	s.rttStats = provider
}

func (s *Sender) TimeUntilSend(_ congestion.ByteCount) time.Time {
	return s.pacer.TimeUntilSend()
}

func (s *Sender) HasPacingBudget(now time.Time) bool {
	return s.pacer.Budget(now) >= s.maxDatagramSize
}

func (s *Sender) OnPacketSent(
	sentTime time.Time,
	bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
) {
	s.OnPacketSentDetail(sentTime, bytesInFlight, congestion.PacketSpaceApplicationData, packetNumber, bytes, isRetransmittable)
}

func (s *Sender) OnPacketSentDetail(
	sentTime time.Time,
	bytesInFlight congestion.ByteCount,
	space congestion.PacketSpace,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
) {
	s.pacer.SentPacket(sentTime, bytes)
	s.bytesInFlight = bytesInFlight

	if space != congestion.PacketSpaceApplicationData {
		return
	}

	priorInFlight := bytesInFlight
	if isRetransmittable && priorInFlight >= bytes {
		priorInFlight -= bytes
	}
	if priorInFlight == 0 && isRetransmittable {
		s.exitingQuiescence = true
	}

	s.lastSentPacket = packetNumber
	s.sampler.OnPacketSent(sentTime, packetNumber, bytes, priorInFlight, isRetransmittable)
}

func (s *Sender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight < s.GetCongestionWindow()
}

func (s *Sender) MaybeExitSlowStart() {}

func (s *Sender) OnPacketAcked(_ congestion.PacketNumber, _, _ congestion.ByteCount, _ time.Time) {}

func (s *Sender) OnCongestionEvent(_ congestion.PacketNumber, _, _ congestion.ByteCount) {}

func (s *Sender) OnRetransmissionTimeout(_ bool) {}

func (s *Sender) OnPacketNeutered(number congestion.PacketNumber) {
	s.sampler.OnPacketNeutered(number)
}

func (s *Sender) SetMaxDatagramSize(size congestion.ByteCount) {
	if size <= 0 {
		return
	}
	wasMin := s.congestionWindow <= s.minCongestionWindow
	s.maxDatagramSize = size
	s.minCongestionWindow = minCongestionWindowPackets * size
	s.maxCongestionWindow = congestion.MaxCongestionWindowPackets * size
	if wasMin || s.congestionWindow < s.minCongestionWindow {
		s.congestionWindow = s.minCongestionWindow
	}
	if s.congestionWindow > s.maxCongestionWindow {
		s.congestionWindow = s.maxCongestionWindow
	}
	s.pacer.SetMaxDatagramSize(size)
}

func (s *Sender) SetApplicationLimited(limited bool) {
	s.explicitApplicationLimited = true
	if limited {
		s.sampler.OnAppLimited()
	}
}

func (s *Sender) InSlowStart() bool {
	return s.mode == ModeStartup
}

func (s *Sender) InRecovery() bool {
	return s.recoveryState != recoveryNotInRecovery
}

func (s *Sender) GetCongestionWindow() congestion.ByteCount {
	if s.mode == ModeProbeRTT {
		return s.probeRTTCongestionWindow()
	}
	if s.InRecovery() {
		return min(s.congestionWindow, s.recoveryWindow)
	}
	return s.congestionWindow
}

func (s *Sender) OnCongestionEventEx(
	priorInFlight congestion.ByteCount,
	eventTime time.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
) {
	currentInFlight := priorInFlight
	for _, p := range ackedPackets {
		currentInFlight -= p.BytesAcked
	}
	for _, p := range lostPackets {
		currentInFlight -= p.BytesLost
	}
	if currentInFlight < 0 {
		currentInFlight = 0
	}
	leastUnacked := congestion.InvalidPacketNumber
	if len(ackedPackets) != 0 {
		leastUnacked = ackedPackets[len(ackedPackets)-1].PacketNumber - 2
		if leastUnacked < 0 {
			leastUnacked = 0
		}
	} else if len(lostPackets) != 0 {
		leastUnacked = lostPackets[len(lostPackets)-1].PacketNumber + 1
	}

	ev := congestion.CongestionEventDetail{
		Space:           congestion.PacketSpaceApplicationData,
		EventTime:       eventTime,
		PriorInFlight:   priorInFlight,
		CurrentInFlight: currentInFlight,
		LeastUnacked:    leastUnacked,
		AckedPackets:    ackedPackets,
		LostPackets:     lostPackets,
	}
	s.OnCongestionEventDetail(&ev)
}

func (s *Sender) OnCongestionEventDetail(ev *congestion.CongestionEventDetail) {
	s.bytesInFlight = ev.CurrentInFlight
	if ev.Space != congestion.PacketSpaceApplicationData {
		return
	}

	if !s.explicitApplicationLimited {
		s.maybeAppLimited(ev.PriorInFlight)
	}

	var isRoundStart bool
	hasLosses := len(ev.LostPackets) != 0
	if len(ev.AckedPackets) != 0 {
		lastAcked := ev.AckedPackets[len(ev.AckedPackets)-1].PacketNumber
		isRoundStart = s.updateRoundTripCounter(lastAcked)
		s.updateRecoveryState(lastAcked, hasLosses, isRoundStart)
	} else if hasLosses {
		s.updateRecoveryState(congestion.InvalidPacketNumber, true, false)
	}

	sample := s.sampler.OnCongestionEvent(
		ev.EventTime,
		ev.AckedPackets,
		ev.LostPackets,
		s.model.maxBandwidthEstimate(),
		sampler.InfBandwidth,
		s.roundTripCount,
	)

	if sample.LastPacketSendState.IsValid {
		s.lastSampleIsAppLimited = sample.LastPacketSendState.IsAppLimited
	}

	s.model.updateLatestDeliverySignals(sample)

	var probeRTTExpired bool
	if sample.SampleRTT != sampler.InfRTT {
		probeRTTExpired = s.model.updateMinRTT(ev.EventTime, sample.SampleRTT)
	}

	inflightAtSend := sample.LastLostPacketSendState.BytesInFlight
	if inflightAtSend <= 0 {
		inflightAtSend = sample.LastPacketSendState.BytesInFlight
	}
	if inflightAtSend <= 0 {
		inflightAtSend = max(ev.PriorInFlight, s.bytesInFlight+sample.BytesLost)
	}

	s.model.recordAcked(sample.BytesAcked)
	if hasLosses {
		s.model.recordLoss(len(ev.LostPackets), sample.BytesLost, inflightAtSend)
	}
	s.model.recordECN(ev.ECN)

	switch s.mode {
	case ModeStartup, ModeDrain:
		s.checkStartupFullBandwidth(isRoundStart, inflightAtSend)
		s.maybeExitStartupOrDrain(ev.EventTime)
	case ModeProbeBW:
		s.updateProbeBW(ev.EventTime, ev.PriorInFlight, sample.BytesAcked, inflightAtSend, sample.SampleRTT, isRoundStart)
	}

	s.maybeEnterOrExitProbeRTT(ev.EventTime, isRoundStart, probeRTTExpired)

	s.calculatePacingRate()
	s.calculateCongestionWindow(sample.BytesAcked, sample.ExtraAcked)
	s.calculateRecoveryWindow(sample.BytesAcked, sample.BytesLost)

	s.sampler.RemoveObsoletePackets(ev.LeastUnacked)

	if isRoundStart {
		if s.mode != ModeProbeBW {
			s.model.updateBaselineLoss(false, 0, 4*s.maxDatagramSize)
		}
		s.model.updateECNAlphaOnRoundStart()
		s.model.resetRoundTracking()
		s.model.advanceLatestDeliverySignals(sample)
	}
}

func (s *Sender) PacingRate() sampler.Bandwidth {
	if s.pacingRate == 0 {
		return sampler.Bandwidth(startupPacingGain * float64(
			sampler.BandwidthFromDelta(s.initialCongestionWindow, s.getMinRTT())))
	}
	return s.pacingRate
}

func (s *Sender) bandwidthForPacer() congestion.ByteCount {
	bps := congestion.ByteCount(s.PacingRate() / sampler.BytesPerSecond)
	minRate := minCongestionWindowPackets * s.maxDatagramSize
	if bps < minRate {
		return minRate
	}
	return bps
}

func (s *Sender) getMinRTT() time.Duration {
	if s.model.minRTT > 0 {
		return s.model.minRTT
	}
	if s.rttStats != nil {
		if minRTT := s.rttStats.MinRTT(); minRTT > 0 {
			return minRTT
		}
	}
	return 100 * time.Millisecond
}

func (s *Sender) targetInflight(gain float64) congestion.ByteCount {
	bdp := s.model.bdp(s.getMinRTT(), gain)
	if bdp == 0 {
		bdp = congestion.ByteCount(gain * float64(s.initialCongestionWindow))
	}
	return max(bdp, s.minCongestionWindow)
}

func (s *Sender) probeRTTCongestionWindow() congestion.ByteCount {
	if s.model.bandwidthEstimate() == 0 || s.model.minRTT == 0 {
		return s.minCongestionWindow
	}
	target := s.model.bdp(s.model.minRTT, probeRttCwndGain)
	return max(s.minCongestionWindow, min(target, s.congestionWindow))
}

func (s *Sender) updateRoundTripCounter(lastAcked congestion.PacketNumber) bool {
	if s.currentRoundTripEnd == congestion.InvalidPacketNumber || lastAcked > s.currentRoundTripEnd {
		s.roundTripCount++
		s.currentRoundTripEnd = s.lastSentPacket
		return true
	}
	return false
}

func (s *Sender) maybeAppLimited(priorInFlight congestion.ByteCount) {
	cwnd := s.GetCongestionWindow()
	if priorInFlight >= cwnd {
		return
	}
	available := cwnd - priorInFlight
	drainLimited := s.mode == ModeDrain && priorInFlight > cwnd/2
	if !drainLimited || available > maxBbrBurstPackets*s.maxDatagramSize {
		s.sampler.OnAppLimited()
	}
}

func (s *Sender) updateRecoveryState(lastAcked congestion.PacketNumber, hasLosses, isRoundStart bool) {
	if !s.isAtFullBandwidth {
		return
	}
	if hasLosses {
		s.endRecoveryAt = s.lastSentPacket
	}
	switch s.recoveryState {
	case recoveryNotInRecovery:
		if hasLosses {
			s.recoveryState = recoveryConservation
			s.recoveryWindow = 0
			s.currentRoundTripEnd = s.lastSentPacket
		}
	case recoveryConservation:
		if isRoundStart {
			s.recoveryState = recoveryGrowth
		}
		fallthrough
	case recoveryGrowth:
		if !hasLosses && lastAcked != congestion.InvalidPacketNumber && lastAcked > s.endRecoveryAt {
			s.recoveryState = recoveryNotInRecovery
		}
	}
}

func (s *Sender) calculatePacingRate() {
	bw := s.model.bandwidthEstimate()
	if bw == 0 {
		return
	}
	margin := 1.0 - s.opts.PacingMargin
	if s.mode == ModeStartup {
		margin = 1.0
	}
	lossComp := 1.0
	if s.mode != ModeDrain && !(s.mode == ModeProbeBW && s.probeBWPhase == ProbeBWDown) {
		lossComp = s.model.randomLossPacingCompensation()
	}
	targetRate := sampler.Bandwidth(s.pacingGain * margin * lossComp * float64(bw))
	if s.isAtFullBandwidth {
		s.pacingRate = targetRate
		return
	}
	if s.pacingRate == 0 && s.rttStats != nil && s.rttStats.MinRTT() > 0 {
		s.pacingRate = sampler.BandwidthFromDelta(s.initialCongestionWindow, s.rttStats.MinRTT())
		return
	}
	if targetRate > s.pacingRate {
		s.pacingRate = targetRate
	}
}

func (s *Sender) calculateCongestionWindow(bytesAcked, excessAcked congestion.ByteCount) {
	if s.mode == ModeProbeRTT {
		return
	}
	targetWindow := s.targetInflight(s.cwndGain)
	ackHeight := s.sampler.MaxAckHeight()
	if !s.isAtFullBandwidth {
		ackHeight = excessAcked
	}
	// Cap ACK aggregation compensation to prevent stale spikes from exploding cwnd.
	ackHeightCap := max(targetWindow, s.initialCongestionWindow)
	if ackHeight > ackHeightCap {
		ackHeight = ackHeightCap
	}
	targetWindow += ackHeight

	if s.isAtFullBandwidth {
		s.congestionWindow = min(targetWindow, s.congestionWindow+bytesAcked)
	} else if s.congestionWindow < targetWindow || s.sampler.TotalBytesAcked() < s.initialCongestionWindow {
		s.congestionWindow += bytesAcked
	}

	// Apply BBRv3 explicit inflight upper bounds (inflight_hi / inflight_lo).
	var capWindow congestion.ByteCount = infByteCount
	if s.mode == ModeProbeBW {
		switch s.probeBWPhase {
		case ProbeBWDown, ProbeBWCruise:
			capWindow = min(capWindow, s.model.inflightWithHeadroom(s.minCongestionWindow))
		case ProbeBWRefill, ProbeBWUp:
			capWindow = min(capWindow, s.model.inflightHi)
		}
	}
	if s.model.inflightLo != infByteCount {
		capWindow = min(capWindow, s.model.inflightLo)
	}
	if capWindow != infByteCount {
		s.congestionWindow = min(s.congestionWindow, capWindow)
	}

	s.congestionWindow = max(s.congestionWindow, s.minCongestionWindow)
	s.congestionWindow = min(s.congestionWindow, s.maxCongestionWindow)
}

func (s *Sender) calculateRecoveryWindow(bytesAcked, bytesLost congestion.ByteCount) {
	if s.recoveryState == recoveryNotInRecovery {
		return
	}
	if s.recoveryWindow == 0 {
		s.recoveryWindow = max(s.minCongestionWindow, s.bytesInFlight+bytesAcked)
		return
	}
	if s.recoveryWindow >= bytesLost {
		s.recoveryWindow -= bytesLost
	} else {
		s.recoveryWindow = s.maxDatagramSize
	}
	if s.recoveryState == recoveryGrowth {
		s.recoveryWindow += bytesAcked
	}
	s.recoveryWindow = max(s.recoveryWindow, s.bytesInFlight+bytesAcked)
	s.recoveryWindow = max(s.minCongestionWindow, s.recoveryWindow)
}
