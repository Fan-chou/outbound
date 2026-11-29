package bbr

import (
	"net"
	"time"

	"github.com/daeuniverse/outbound/pkg/congestion/pacer"
	"github.com/daeuniverse/outbound/pkg/congestion/sampler"
	rand "github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/olicesx/quic-go/congestion"
)

const (
	initialCongestionWindowPackets = 32
	minCongestionWindowPackets     = 4

	defaultHighGain                             = 2.885
	minRttExpiry                                = 10 * time.Second
	probeRttTime                                = 200 * time.Millisecond
	startupGrowthTarget                         = 1.25
	roundTripsWithoutGrowthBeforeExitingStartup = int64(3)

	defaultStartupFullLossCount  = 8
	quicBbr2DefaultLossThreshold = 0.02
	maxBbrBurstPackets           = 3
)

var pacingGain = [...]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

const (
	gainCycleLength     = len(pacingGain)
	bandwidthWindowSize = gainCycleLength + 2
)

type bbrMode int

const (
	bbrModeStartup bbrMode = iota
	bbrModeDrain
	bbrModeProbeBw
	bbrModeProbeRtt
)

type bbrRecoveryState int

const (
	bbrRecoveryStateNotInRecovery bbrRecoveryState = iota
	bbrRecoveryStateConservation
	bbrRecoveryStateGrowth
)

// Clock re-exports sampler.Clock for callers constructing a BBR sender.
type Clock = sampler.Clock

// DefaultClock re-exports sampler.DefaultClock.
type DefaultClock = sampler.DefaultClock

type bbrSender struct {
	rttStats congestion.RTTStatsProvider
	clock    sampler.Clock
	pacer    *pacer.Pacer

	mode bbrMode

	sampler             *sampler.BandwidthSampler
	roundTripCount      sampler.RoundTripCount
	lastSentPacket      congestion.PacketNumber
	currentRoundTripEnd congestion.PacketNumber

	numLossEventsInRound uint64
	bytesLostInRound     congestion.ByteCount

	maxBandwidth *sampler.WindowedFilter[sampler.Bandwidth, sampler.RoundTripCount]

	minRtt          time.Duration
	minRttTimestamp time.Time

	congestionWindow        congestion.ByteCount
	initialCongestionWindow congestion.ByteCount
	maxCongestionWindow     congestion.ByteCount
	minCongestionWindow     congestion.ByteCount

	highGain                     float64
	highCwndGain                 float64
	drainGain                    float64
	pacingRate                   sampler.Bandwidth
	pacingGain                   float64
	congestionWindowGain         float64
	congestionWindowGainConstant float64
	numStartupRtts               int64

	cycleCurrentOffset int
	lastCycleStart     time.Time

	isAtFullBandwidth          bool
	roundsWithoutBandwidthGain int64
	bandwidthAtLastRound       sampler.Bandwidth

	exitingQuiescence   bool
	exitProbeRttAt      time.Time
	probeRttRoundPassed bool

	lastSampleIsAppLimited     bool
	explicitApplicationLimited bool
	hasNoAppLimitedSample      bool

	recoveryState  bbrRecoveryState
	endRecoveryAt  congestion.PacketNumber
	recoveryWindow congestion.ByteCount

	enableAckAggregationDuringStartup bool
	expireAckAggregationInStartup     bool
	drainToTarget                     bool

	detectOvershooting                            bool
	bytesLostWhileDetectingOvershooting           congestion.ByteCount
	bytesLostMultiplierWhileDetectingOvershooting uint8
	cwndToCalculateMinPacingRate                  congestion.ByteCount

	maxDatagramSize congestion.ByteCount
	bytesInFlight   congestion.ByteCount
}

var (
	_ congestion.CongestionControl            = &bbrSender{}
	_ congestion.PacketSentDetailObserver     = &bbrSender{}
	_ congestion.DetailedCongestionObserver   = &bbrSender{}
	_ congestion.PacketNeuterObserver         = &bbrSender{}
	_ congestion.ApplicationLimitedController = &bbrSender{}
)

func NewBbrSender(clock sampler.Clock, initialMaxDatagramSize congestion.ByteCount) *bbrSender {
	if clock == nil {
		clock = sampler.DefaultClock{}
	}
	if initialMaxDatagramSize <= 0 {
		initialMaxDatagramSize = congestion.InitialPacketSizeIPv4
	}
	return newBbrSender(
		clock,
		initialMaxDatagramSize,
		initialCongestionWindowPackets*initialMaxDatagramSize,
		congestion.MaxCongestionWindowPackets*initialMaxDatagramSize,
	)
}

func newBbrSender(
	clock sampler.Clock,
	initialMaxDatagramSize,
	initialCongestionWindow,
	initialMaxCongestionWindow congestion.ByteCount,
) *bbrSender {
	b := &bbrSender{
		clock:                        clock,
		mode:                         bbrModeStartup,
		sampler:                      sampler.NewBandwidthSampler(sampler.RoundTripCount(bandwidthWindowSize)),
		lastSentPacket:               congestion.InvalidPacketNumber,
		currentRoundTripEnd:          congestion.InvalidPacketNumber,
		maxBandwidth:                 sampler.NewWindowedFilter(sampler.RoundTripCount(bandwidthWindowSize), sampler.MaxFilter[sampler.Bandwidth]),
		congestionWindow:             initialCongestionWindow,
		initialCongestionWindow:      initialCongestionWindow,
		maxCongestionWindow:          initialMaxCongestionWindow,
		minCongestionWindow:          minCongestionWindowPackets * initialMaxDatagramSize,
		highGain:                     defaultHighGain,
		highCwndGain:                 defaultHighGain,
		drainGain:                    1.0 / defaultHighGain,
		pacingGain:                   1.0,
		congestionWindowGain:         1.0,
		congestionWindowGainConstant: 2.0,
		numStartupRtts:               roundTripsWithoutGrowthBeforeExitingStartup,
		recoveryState:                bbrRecoveryStateNotInRecovery,
		endRecoveryAt:                congestion.InvalidPacketNumber,
		recoveryWindow:               initialMaxCongestionWindow,
		bytesLostMultiplierWhileDetectingOvershooting: 2,
		cwndToCalculateMinPacingRate:                  initialCongestionWindow,
		maxDatagramSize:                               initialMaxDatagramSize,
	}
	b.pacer = pacer.NewPacer(initialMaxDatagramSize, b.bandwidthForPacer)
	b.enterStartupMode(b.clock.Now())
	b.setHighCwndGain(2.0)
	return b
}

func (b *bbrSender) SetRTTStatsProvider(provider congestion.RTTStatsProvider) {
	b.rttStats = provider
}

func (b *bbrSender) TimeUntilSend(_ congestion.ByteCount) time.Time {
	return b.pacer.TimeUntilSend()
}

func (b *bbrSender) HasPacingBudget(now time.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *bbrSender) OnPacketSent(
	sentTime time.Time,
	bytesInFlight congestion.ByteCount,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
) {
	b.OnPacketSentDetail(sentTime, bytesInFlight, congestion.PacketSpaceApplicationData, packetNumber, bytes, isRetransmittable)
}

func (b *bbrSender) OnPacketSentDetail(
	sentTime time.Time,
	bytesInFlight congestion.ByteCount,
	space congestion.PacketSpace,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	isRetransmittable bool,
) {
	b.pacer.SentPacket(sentTime, bytes)
	b.bytesInFlight = bytesInFlight

	if space != congestion.PacketSpaceApplicationData {
		return
	}

	priorInFlight := bytesInFlight
	if isRetransmittable && priorInFlight >= bytes {
		priorInFlight -= bytes
	}
	if priorInFlight == 0 && isRetransmittable {
		b.exitingQuiescence = true
	}

	b.lastSentPacket = packetNumber
	b.sampler.OnPacketSent(sentTime, packetNumber, bytes, priorInFlight, isRetransmittable)
}

func (b *bbrSender) CanSend(bytesInFlight congestion.ByteCount) bool {
	return bytesInFlight < b.GetCongestionWindow()
}

func (b *bbrSender) MaybeExitSlowStart()                                                               {}
func (b *bbrSender) OnPacketAcked(_ congestion.PacketNumber, _, _ congestion.ByteCount, _ time.Time)   {}
func (b *bbrSender) OnCongestionEvent(_ congestion.PacketNumber, _, _ congestion.ByteCount)            {}
func (b *bbrSender) OnRetransmissionTimeout(_ bool)                                                    {}
func (b *bbrSender) OnPacketNeutered(pn congestion.PacketNumber)                                       { b.sampler.OnPacketNeutered(pn) }

func (b *bbrSender) SetMaxDatagramSize(s congestion.ByteCount) {
	if s <= 0 {
		return
	}
	cwndIsMinCwnd := b.congestionWindow <= b.minCongestionWindow
	b.maxDatagramSize = s
	b.minCongestionWindow = minCongestionWindowPackets * s
	b.maxCongestionWindow = congestion.MaxCongestionWindowPackets * s
	if cwndIsMinCwnd || b.congestionWindow < b.minCongestionWindow {
		b.congestionWindow = b.minCongestionWindow
	}
	if b.congestionWindow > b.maxCongestionWindow {
		b.congestionWindow = b.maxCongestionWindow
	}
	b.pacer.SetMaxDatagramSize(s)
}

func (b *bbrSender) InSlowStart() bool {
	return b.mode == bbrModeStartup
}

func (b *bbrSender) InRecovery() bool {
	return b.recoveryState != bbrRecoveryStateNotInRecovery
}

func (b *bbrSender) GetCongestionWindow() congestion.ByteCount {
	if b.mode == bbrModeProbeRtt {
		return b.probeRttCongestionWindow()
	}
	if b.InRecovery() {
		return min(b.congestionWindow, b.recoveryWindow)
	}
	return b.congestionWindow
}

func (b *bbrSender) OnCongestionEventEx(priorInFlight congestion.ByteCount, eventTime time.Time, ackedPackets []congestion.AckedPacketInfo, lostPackets []congestion.LostPacketInfo) {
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
	b.OnCongestionEventDetail(&ev)
}

func (b *bbrSender) OnCongestionEventDetail(ev *congestion.CongestionEventDetail) {
	b.bytesInFlight = ev.CurrentInFlight
	if ev.Space != congestion.PacketSpaceApplicationData {
		return
	}

	totalBytesAckedBefore := b.sampler.TotalBytesAcked()
	totalBytesLostBefore := b.sampler.TotalBytesLost()

	if !b.explicitApplicationLimited {
		b.maybeApplimited(ev.PriorInFlight)
	}

	var isRoundStart, minRttExpired bool
	if len(ev.AckedPackets) != 0 {
		lastAckedPacket := ev.AckedPackets[len(ev.AckedPackets)-1].PacketNumber
		isRoundStart = b.updateRoundTripCounter(lastAckedPacket)
		b.updateRecoveryState(lastAckedPacket, len(ev.LostPackets) != 0, isRoundStart)
	} else if len(ev.LostPackets) != 0 {
		b.updateRecoveryState(congestion.InvalidPacketNumber, true, false)
	}

	sample := b.sampler.OnCongestionEvent(
		ev.EventTime,
		ev.AckedPackets,
		ev.LostPackets,
		b.maxBandwidth.GetBest(),
		sampler.InfBandwidth,
		b.roundTripCount,
	)
	if sample.LastPacketSendState.IsValid {
		b.lastSampleIsAppLimited = sample.LastPacketSendState.IsAppLimited
		b.hasNoAppLimitedSample = b.hasNoAppLimitedSample || !b.lastSampleIsAppLimited
	}
	if totalBytesAckedBefore != b.sampler.TotalBytesAcked() {
		if !sample.SampleIsAppLimited || sample.SampleMaxBandwidth > b.maxBandwidth.GetBest() {
			b.maxBandwidth.Update(sample.SampleMaxBandwidth, b.roundTripCount)
		}
	}

	if sample.SampleRTT != sampler.InfRTT {
		minRttExpired = b.maybeUpdateMinRtt(ev.EventTime, sample.SampleRTT)
	}
	bytesLost := b.sampler.TotalBytesLost() - totalBytesLostBefore
	excessAcked := sample.ExtraAcked
	lastPacketSendState := sample.LastPacketSendState

	if len(ev.LostPackets) != 0 {
		b.numLossEventsInRound++
		b.bytesLostInRound += bytesLost
	}

	if b.mode == bbrModeProbeBw {
		b.updateGainCyclePhase(ev.EventTime, ev.PriorInFlight, len(ev.LostPackets) != 0)
	}

	if isRoundStart && !b.isAtFullBandwidth {
		b.checkIfFullBandwidthReached(&lastPacketSendState)
	}

	b.maybeExitStartupOrDrain(ev.EventTime)
	b.maybeEnterOrExitProbeRtt(ev.EventTime, isRoundStart, minRttExpired)

	bytesAcked := b.sampler.TotalBytesAcked() - totalBytesAckedBefore
	b.calculatePacingRate(bytesLost)
	b.calculateCongestionWindow(bytesAcked, excessAcked)
	b.calculateRecoveryWindow(bytesAcked, bytesLost)

	b.sampler.RemoveObsoletePackets(ev.LeastUnacked)

	if isRoundStart {
		b.numLossEventsInRound = 0
		b.bytesLostInRound = 0
	}
}

func (b *bbrSender) PacingRate() sampler.Bandwidth {
	if b.pacingRate == 0 {
		return sampler.Bandwidth(b.highGain * float64(
			sampler.BandwidthFromDelta(b.initialCongestionWindow, b.getMinRtt())))
	}
	return b.pacingRate
}

func (b *bbrSender) setHighCwndGain(highCwndGain float64) {
	b.highCwndGain = highCwndGain
	if b.mode == bbrModeStartup {
		b.congestionWindowGain = highCwndGain
	}
}

func (b *bbrSender) bandwidthEstimate() sampler.Bandwidth {
	return b.maxBandwidth.GetBest()
}

func (b *bbrSender) bandwidthForPacer() congestion.ByteCount {
	bps := congestion.ByteCount(b.PacingRate() / sampler.BytesPerSecond)
	minRate := minCongestionWindowPackets * b.maxDatagramSize
	if bps < minRate {
		return minRate
	}
	return bps
}

func (b *bbrSender) getMinRtt() time.Duration {
	if b.minRtt != 0 {
		return b.minRtt
	}
	if b.rttStats != nil {
		if minRtt := b.rttStats.MinRTT(); minRtt != 0 {
			return minRtt
		}
	}
	return 100 * time.Millisecond
}

func (b *bbrSender) getTargetCongestionWindow(gain float64) congestion.ByteCount {
	bdp := sampler.BDPFromRTTAndBandwidth(b.getMinRtt(), b.bandwidthEstimate())
	congestionWindow := congestion.ByteCount(gain * float64(bdp))
	if congestionWindow == 0 {
		congestionWindow = congestion.ByteCount(gain * float64(b.initialCongestionWindow))
	}
	return max(congestionWindow, b.minCongestionWindow)
}

func (b *bbrSender) probeRttCongestionWindow() congestion.ByteCount {
	if b.bandwidthEstimate() == 0 || b.minRtt == 0 {
		return b.minCongestionWindow
	}
	target := sampler.BDPFromRTTAndBandwidth(b.minRtt, b.bandwidthEstimate()) / 2
	return max(b.minCongestionWindow, min(target, b.congestionWindow))
}

func (b *bbrSender) maybeUpdateMinRtt(now time.Time, sampleMinRtt time.Duration) bool {
	minRttExpired := b.minRtt != 0 && now.After(b.minRttTimestamp.Add(minRttExpiry))
	if minRttExpired || sampleMinRtt < b.minRtt || b.minRtt == 0 {
		b.minRtt = sampleMinRtt
		b.minRttTimestamp = now
	}
	return minRttExpired
}

func (b *bbrSender) enterStartupMode(_ time.Time) {
	b.mode = bbrModeStartup
	b.pacingGain = b.highGain
	b.congestionWindowGain = b.highCwndGain
}

func (b *bbrSender) enterProbeBandwidthMode(now time.Time) {
	b.mode = bbrModeProbeBw
	b.congestionWindowGain = b.congestionWindowGainConstant
	b.cycleCurrentOffset = int(rand.Int31n(congestion.PacketsPerConnectionID)) % (gainCycleLength - 1)
	if b.cycleCurrentOffset >= 1 {
		b.cycleCurrentOffset++
	}
	b.lastCycleStart = now
	b.pacingGain = pacingGain[b.cycleCurrentOffset]
}

func (b *bbrSender) updateRoundTripCounter(lastAckedPacket congestion.PacketNumber) bool {
	if b.currentRoundTripEnd == congestion.InvalidPacketNumber || lastAckedPacket > b.currentRoundTripEnd {
		b.roundTripCount++
		b.currentRoundTripEnd = b.lastSentPacket
		return true
	}
	return false
}

func (b *bbrSender) updateGainCyclePhase(now time.Time, priorInFlight congestion.ByteCount, hasLosses bool) {
	shouldAdvanceGainCycling := now.After(b.lastCycleStart.Add(b.getMinRtt()))
	if b.pacingGain > 1.0 && !hasLosses && priorInFlight < b.getTargetCongestionWindow(b.pacingGain) {
		shouldAdvanceGainCycling = false
	}
	if b.pacingGain < 1.0 && b.bytesInFlight <= b.getTargetCongestionWindow(1) {
		shouldAdvanceGainCycling = true
	}
	if shouldAdvanceGainCycling {
		b.cycleCurrentOffset = (b.cycleCurrentOffset + 1) % gainCycleLength
		b.lastCycleStart = now
		if b.drainToTarget && b.pacingGain < 1 &&
			pacingGain[b.cycleCurrentOffset] == 1 &&
			b.bytesInFlight > b.getTargetCongestionWindow(1) {
			return
		}
		b.pacingGain = pacingGain[b.cycleCurrentOffset]
	}
}

func (b *bbrSender) checkIfFullBandwidthReached(lastPacketSendState *sampler.SendTimeState) {
	if b.lastSampleIsAppLimited {
		return
	}
	target := sampler.Bandwidth(float64(b.bandwidthAtLastRound) * startupGrowthTarget)
	if b.bandwidthEstimate() >= target {
		b.bandwidthAtLastRound = b.bandwidthEstimate()
		b.roundsWithoutBandwidthGain = 0
		if b.expireAckAggregationInStartup {
			b.sampler.ResetMaxAckHeightTracker(0, b.roundTripCount)
		}
		return
	}
	b.roundsWithoutBandwidthGain++
	if b.roundsWithoutBandwidthGain >= b.numStartupRtts ||
		b.shouldExitStartupDueToLoss(lastPacketSendState) {
		b.isAtFullBandwidth = true
	}
}

func (b *bbrSender) SetApplicationLimited(limited bool) {
	b.explicitApplicationLimited = true
	if limited {
		b.sampler.OnAppLimited()
	}
}

func (b *bbrSender) maybeApplimited(bytesInFlight congestion.ByteCount) {
	congestionWindow := b.GetCongestionWindow()
	if bytesInFlight >= congestionWindow {
		return
	}
	availableBytes := congestionWindow - bytesInFlight
	drainLimited := b.mode == bbrModeDrain && bytesInFlight > congestionWindow/2
	if !drainLimited || availableBytes > maxBbrBurstPackets*b.maxDatagramSize {
		b.sampler.OnAppLimited()
	}
}

func (b *bbrSender) maybeExitStartupOrDrain(now time.Time) {
	if b.mode == bbrModeStartup && b.isAtFullBandwidth {
		b.mode = bbrModeDrain
		b.pacingGain = b.drainGain
		b.congestionWindowGain = b.highCwndGain
	}
	if b.mode == bbrModeDrain && b.bytesInFlight <= b.getTargetCongestionWindow(1) {
		b.enterProbeBandwidthMode(now)
	}
}

func (b *bbrSender) maybeEnterOrExitProbeRtt(now time.Time, isRoundStart, minRttExpired bool) {
	if minRttExpired && !b.exitingQuiescence && b.mode != bbrModeProbeRtt {
		b.mode = bbrModeProbeRtt
		b.pacingGain = 1.0
		b.exitProbeRttAt = time.Time{}
	}
	if b.mode == bbrModeProbeRtt {
		b.sampler.OnAppLimited()
		if b.exitProbeRttAt.IsZero() {
			if b.bytesInFlight < b.probeRttCongestionWindow()+congestion.MaxPacketBufferSize {
				b.exitProbeRttAt = now.Add(probeRttTime)
				b.probeRttRoundPassed = false
			}
		} else {
			if isRoundStart {
				b.probeRttRoundPassed = true
			}
			if now.Sub(b.exitProbeRttAt) >= 0 && b.probeRttRoundPassed {
				b.minRttTimestamp = now
				if !b.isAtFullBandwidth {
					b.enterStartupMode(now)
				} else {
					b.enterProbeBandwidthMode(now)
				}
			}
		}
	}
	b.exitingQuiescence = false
}

func (b *bbrSender) updateRecoveryState(lastAckedPacket congestion.PacketNumber, hasLosses, isRoundStart bool) {
	if !b.isAtFullBandwidth {
		return
	}
	if hasLosses {
		b.endRecoveryAt = b.lastSentPacket
	}
	switch b.recoveryState {
	case bbrRecoveryStateNotInRecovery:
		if hasLosses {
			b.recoveryState = bbrRecoveryStateConservation
			b.recoveryWindow = 0
			b.currentRoundTripEnd = b.lastSentPacket
		}
	case bbrRecoveryStateConservation:
		if isRoundStart {
			b.recoveryState = bbrRecoveryStateGrowth
		}
		fallthrough
	case bbrRecoveryStateGrowth:
		if !hasLosses && lastAckedPacket != congestion.InvalidPacketNumber && lastAckedPacket > b.endRecoveryAt {
			b.recoveryState = bbrRecoveryStateNotInRecovery
		}
	}
}

func (b *bbrSender) calculatePacingRate(bytesLost congestion.ByteCount) {
	if b.bandwidthEstimate() == 0 {
		return
	}
	targetRate := sampler.Bandwidth(b.pacingGain * float64(b.bandwidthEstimate()))
	if b.isAtFullBandwidth {
		b.pacingRate = targetRate
		return
	}
	if b.pacingRate == 0 && b.rttStats != nil && b.rttStats.MinRTT() != 0 {
		b.pacingRate = sampler.BandwidthFromDelta(b.initialCongestionWindow, b.rttStats.MinRTT())
		return
	}
	if b.detectOvershooting {
		b.bytesLostWhileDetectingOvershooting += bytesLost
		if b.pacingRate > targetRate && b.bytesLostWhileDetectingOvershooting > 0 {
			if b.hasNoAppLimitedSample ||
				b.bytesLostWhileDetectingOvershooting*congestion.ByteCount(b.bytesLostMultiplierWhileDetectingOvershooting) > b.initialCongestionWindow {
				b.pacingRate = max(targetRate, sampler.BandwidthFromDelta(b.cwndToCalculateMinPacingRate, b.rttStats.MinRTT()))
				b.bytesLostWhileDetectingOvershooting = 0
				b.detectOvershooting = false
			}
		}
	}
	b.pacingRate = max(b.pacingRate, targetRate)
}

func (b *bbrSender) calculateCongestionWindow(bytesAcked, excessAcked congestion.ByteCount) {
	if b.mode == bbrModeProbeRtt {
		return
	}
	targetWindow := b.getTargetCongestionWindow(b.congestionWindowGain)
	if b.isAtFullBandwidth {
		targetWindow += b.sampler.MaxAckHeight()
	} else if b.enableAckAggregationDuringStartup {
		targetWindow += excessAcked
	}
	if b.isAtFullBandwidth {
		b.congestionWindow = min(targetWindow, b.congestionWindow+bytesAcked)
	} else if b.congestionWindow < targetWindow ||
		b.sampler.TotalBytesAcked() < b.initialCongestionWindow {
		b.congestionWindow += bytesAcked
	}
	b.congestionWindow = max(b.congestionWindow, b.minCongestionWindow)
	b.congestionWindow = min(b.congestionWindow, b.maxCongestionWindow)
}

func (b *bbrSender) calculateRecoveryWindow(bytesAcked, bytesLost congestion.ByteCount) {
	if b.recoveryState == bbrRecoveryStateNotInRecovery {
		return
	}
	if b.recoveryWindow == 0 {
		b.recoveryWindow = max(b.minCongestionWindow, b.bytesInFlight+bytesAcked)
		return
	}
	if b.recoveryWindow >= bytesLost {
		b.recoveryWindow -= bytesLost
	} else {
		b.recoveryWindow = b.maxDatagramSize
	}
	if b.recoveryState == bbrRecoveryStateGrowth {
		b.recoveryWindow += bytesAcked
	}
	b.recoveryWindow = max(b.recoveryWindow, b.bytesInFlight+bytesAcked)
	b.recoveryWindow = max(b.minCongestionWindow, b.recoveryWindow)
}

func (b *bbrSender) shouldExitStartupDueToLoss(lastPacketSendState *sampler.SendTimeState) bool {
	if b.numLossEventsInRound < defaultStartupFullLossCount || !lastPacketSendState.IsValid {
		return false
	}
	inflightAtSend := lastPacketSendState.BytesInFlight
	return inflightAtSend > 0 && b.bytesLostInRound > congestion.ByteCount(float64(inflightAtSend)*quicBbr2DefaultLossThreshold)
}

func GetInitialPacketSize(addr net.Addr) congestion.ByteCount {
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		if udpAddr.IP.To4() != nil {
			return congestion.InitialPacketSizeIPv4
		}
		return congestion.InitialPacketSizeIPv6
	}
	return congestion.MinInitialPacketSize
}
