package sampler

import (
	"time"

	"github.com/olicesx/quic-go/congestion"
)

const (
	defaultConnectionStateMapQueueSize = 256
	defaultCandidatesBufferSize        = 256
)

type RoundTripCount uint64

// SendTimeState captures connection counters when a packet was transmitted.
type SendTimeState struct {
	IsValid         bool
	IsAppLimited    bool
	TotalBytesSent  congestion.ByteCount
	TotalBytesAcked congestion.ByteCount
	TotalBytesLost  congestion.ByteCount
	// BytesInFlight includes the packet itself at send time (tx_in_flight).
	BytesInFlight congestion.ByteCount
}

type extraAckedEvent struct {
	extraAcked congestion.ByteCount
	bytesAcked congestion.ByteCount
	timeDelta  time.Duration
	round      RoundTripCount
}

func maxExtraAckedEventFunc(a, b extraAckedEvent) int {
	if a.extraAcked > b.extraAcked {
		return 1
	}
	if a.extraAcked < b.extraAcked {
		return -1
	}
	return 0
}

type bandwidthSample struct {
	bandwidth   Bandwidth
	rtt         time.Duration
	sendRate    Bandwidth
	stateAtSend SendTimeState
}

type maxAckHeightTracker struct {
	maxAckHeightFilter                     *WindowedFilter[extraAckedEvent, RoundTripCount]
	aggregationEpochStartTime              time.Time
	aggregationEpochBytes                  congestion.ByteCount
	lastSentPacketNumberBeforeEpoch        congestion.PacketNumber
	numAckAggregationEpochs                uint64
	ackAggregationBandwidthThreshold       float64
	startNewAggregationEpochAfterFullRound bool
	reduceExtraAckedOnBandwidthIncrease    bool
}

func newMaxAckHeightTracker(windowLength RoundTripCount) *maxAckHeightTracker {
	return &maxAckHeightTracker{
		maxAckHeightFilter:               NewWindowedFilter(windowLength, maxExtraAckedEventFunc),
		lastSentPacketNumberBeforeEpoch:  congestion.InvalidPacketNumber,
		ackAggregationBandwidthThreshold: 1.0,
	}
}

func (m *maxAckHeightTracker) Get() congestion.ByteCount {
	return m.maxAckHeightFilter.GetBest().extraAcked
}

func (m *maxAckHeightTracker) Update(
	bandwidthEstimate Bandwidth,
	isNewMaxBandwidth bool,
	roundTripCount RoundTripCount,
	lastSentPacketNumber congestion.PacketNumber,
	lastAckedPacketNumber congestion.PacketNumber,
	ackTime time.Time,
	bytesAcked congestion.ByteCount,
) congestion.ByteCount {
	forceNewEpoch := false

	if m.reduceExtraAckedOnBandwidthIncrease && isNewMaxBandwidth {
		best := m.maxAckHeightFilter.GetBest()
		secondBest := m.maxAckHeightFilter.GetSecondBest()
		thirdBest := m.maxAckHeightFilter.GetThirdBest()
		m.maxAckHeightFilter.Clear()

		for _, entry := range [3]extraAckedEvent{best, secondBest, thirdBest} {
			if entry.bytesAcked == 0 {
				continue
			}
			expectedBytesAcked := BytesFromBandwidthAndTimeDelta(bandwidthEstimate, entry.timeDelta)
			if expectedBytesAcked < entry.bytesAcked {
				entry.extraAcked = entry.bytesAcked - expectedBytesAcked
				m.maxAckHeightFilter.Update(entry, entry.round)
			}
		}
	}

	if m.startNewAggregationEpochAfterFullRound &&
		m.lastSentPacketNumberBeforeEpoch != congestion.InvalidPacketNumber &&
		lastAckedPacketNumber != congestion.InvalidPacketNumber &&
		lastAckedPacketNumber > m.lastSentPacketNumberBeforeEpoch {
		forceNewEpoch = true
	}
	if m.aggregationEpochStartTime.IsZero() || forceNewEpoch {
		m.aggregationEpochBytes = bytesAcked
		m.aggregationEpochStartTime = ackTime
		m.lastSentPacketNumberBeforeEpoch = lastSentPacketNumber
		m.numAckAggregationEpochs++
		return 0
	}

	aggregationDelta := ackTime.Sub(m.aggregationEpochStartTime)
	expectedBytesAcked := BytesFromBandwidthAndTimeDelta(bandwidthEstimate, aggregationDelta)
	if m.aggregationEpochBytes <= congestion.ByteCount(m.ackAggregationBandwidthThreshold*float64(expectedBytesAcked)) {
		m.aggregationEpochBytes = bytesAcked
		m.aggregationEpochStartTime = ackTime
		m.lastSentPacketNumberBeforeEpoch = lastSentPacketNumber
		m.numAckAggregationEpochs++
		return 0
	}

	m.aggregationEpochBytes += bytesAcked
	if m.aggregationEpochBytes <= expectedBytesAcked {
		return 0
	}

	extraBytesAcked := m.aggregationEpochBytes - expectedBytesAcked
	newEvent := extraAckedEvent{
		extraAcked: extraBytesAcked,
		bytesAcked: m.aggregationEpochBytes,
		timeDelta:  aggregationDelta,
		round:      roundTripCount,
	}
	m.maxAckHeightFilter.Update(newEvent, roundTripCount)
	return extraBytesAcked
}

func (m *maxAckHeightTracker) SetFilterWindowLength(length RoundTripCount) {
	m.maxAckHeightFilter.SetWindowLength(length)
}

func (m *maxAckHeightTracker) Reset(newHeight congestion.ByteCount, newTime RoundTripCount) {
	m.maxAckHeightFilter.Reset(extraAckedEvent{
		extraAcked: newHeight,
		round:      newTime,
	}, newTime)
}

type ackPoint struct {
	ackTime         time.Time
	totalBytesAcked congestion.ByteCount
}

type recentAckPoints struct {
	ackPoints [2]ackPoint
}

func (r *recentAckPoints) Update(ackTime time.Time, totalBytesAcked congestion.ByteCount) {
	if ackTime.Before(r.ackPoints[1].ackTime) {
		r.ackPoints[1].ackTime = ackTime
	} else if ackTime.After(r.ackPoints[1].ackTime) {
		r.ackPoints[0] = r.ackPoints[1]
		r.ackPoints[1].ackTime = ackTime
	}
	r.ackPoints[1].totalBytesAcked = totalBytesAcked
}

func (r *recentAckPoints) Clear() {
	r.ackPoints[0] = ackPoint{}
	r.ackPoints[1] = ackPoint{}
}

func (r *recentAckPoints) MostRecentPoint() *ackPoint {
	return &r.ackPoints[1]
}

func (r *recentAckPoints) LessRecentPoint() *ackPoint {
	if r.ackPoints[0].totalBytesAcked != 0 {
		return &r.ackPoints[0]
	}
	return &r.ackPoints[1]
}

type connectionStateOnSentPacket struct {
	sentTime                        time.Time
	size                            congestion.ByteCount
	totalBytesSentAtLastAckedPacket congestion.ByteCount
	lastAckedPacketSentTime         time.Time
	lastAckedPacketAckTime          time.Time
	sendTimeState                   SendTimeState
}

// CongestionEventSample summarizes delivery, RTT, inflight, and ACK aggregation
// metrics produced by a single ACK or loss-timeout event.
type CongestionEventSample struct {
	SampleMaxBandwidth      Bandwidth
	SampleIsAppLimited      bool
	SampleRTT               time.Duration
	SampleMaxInflight       congestion.ByteCount
	LastPacketSendState     SendTimeState
	LastLostPacketSendState SendTimeState
	ExtraAcked              congestion.ByteCount
	BytesAcked              congestion.ByteCount
	BytesLost               congestion.ByteCount
}

// BandwidthSampler tracks transmitted packets and computes delivery-rate samples.
type BandwidthSampler struct {
	totalBytesSent     congestion.ByteCount
	totalBytesAcked    congestion.ByteCount
	totalBytesLost     congestion.ByteCount
	totalBytesNeutered congestion.ByteCount

	totalBytesSentAtLastAckedPacket congestion.ByteCount
	lastAckedPacketSentTime         time.Time
	lastAckedPacketAckTime          time.Time

	lastSentPacket  congestion.PacketNumber
	lastAckedPacket congestion.PacketNumber

	isAppLimited         bool
	endOfAppLimitedPhase congestion.PacketNumber

	connectionStateMap *PacketNumberIndexedQueue[connectionStateOnSentPacket]

	recentAckPoints recentAckPoints
	a0Candidates    RingBuffer[ackPoint]

	maxAckHeightTracker              *maxAckHeightTracker
	totalBytesAckedAfterLastAckEvent congestion.ByteCount

	overestimateAvoidance              bool
	limitMaxAckHeightTrackerBySendRate bool
}

func NewBandwidthSampler(maxAckHeightTrackerWindowLength RoundTripCount) *BandwidthSampler {
	b := &BandwidthSampler{
		maxAckHeightTracker:  newMaxAckHeightTracker(maxAckHeightTrackerWindowLength),
		connectionStateMap:   NewPacketNumberIndexedQueue[connectionStateOnSentPacket](defaultConnectionStateMapQueueSize),
		lastSentPacket:       congestion.InvalidPacketNumber,
		lastAckedPacket:      congestion.InvalidPacketNumber,
		endOfAppLimitedPhase: congestion.InvalidPacketNumber,
	}
	b.a0Candidates.Init(defaultCandidatesBufferSize)
	return b
}

func (b *BandwidthSampler) MaxAckHeight() congestion.ByteCount {
	return b.maxAckHeightTracker.Get()
}

func (b *BandwidthSampler) SetMaxAckHeightTrackerWindowLength(length RoundTripCount) {
	b.maxAckHeightTracker.SetFilterWindowLength(length)
}

func (b *BandwidthSampler) ResetMaxAckHeightTracker(newHeight congestion.ByteCount, newTime RoundTripCount) {
	b.maxAckHeightTracker.Reset(newHeight, newTime)
}

func (b *BandwidthSampler) SetStartNewAggregationEpochAfterFullRound(value bool) {
	b.maxAckHeightTracker.startNewAggregationEpochAfterFullRound = value
}

func (b *BandwidthSampler) SetLimitMaxAckHeightTrackerBySendRate(value bool) {
	b.limitMaxAckHeightTrackerBySendRate = value
}

func (b *BandwidthSampler) SetReduceExtraAckedOnBandwidthIncrease(value bool) {
	b.maxAckHeightTracker.reduceExtraAckedOnBandwidthIncrease = value
}

func (b *BandwidthSampler) EnableOverestimateAvoidance() {
	if b.overestimateAvoidance {
		return
	}
	b.overestimateAvoidance = true
	b.maxAckHeightTracker.ackAggregationBandwidthThreshold = 2.0
}

// OnPacketSent records a transmitted application-data packet.
// priorInFlight is the number of bytes in flight BEFORE adding bytes.
func (b *BandwidthSampler) OnPacketSent(
	sentTime time.Time,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	priorInFlight congestion.ByteCount,
	isRetransmittable bool,
) {
	b.lastSentPacket = packetNumber
	if !isRetransmittable {
		return
	}

	b.totalBytesSent += bytes

	if priorInFlight == 0 {
		b.lastAckedPacketAckTime = sentTime
		if b.overestimateAvoidance {
			b.recentAckPoints.Clear()
			b.recentAckPoints.Update(sentTime, b.totalBytesAcked)
			b.a0Candidates.Clear()
			b.a0Candidates.PushBack(*b.recentAckPoints.MostRecentPoint())
		}
		b.totalBytesSentAtLastAckedPacket = b.totalBytesSent
		b.lastAckedPacketSentTime = sentTime
	}

	b.connectionStateMap.Emplace(packetNumber, connectionStateOnSentPacket{
		sentTime:                        sentTime,
		size:                            bytes,
		totalBytesSentAtLastAckedPacket: b.totalBytesSentAtLastAckedPacket,
		lastAckedPacketSentTime:         b.lastAckedPacketSentTime,
		lastAckedPacketAckTime:          b.lastAckedPacketAckTime,
		sendTimeState: SendTimeState{
			IsValid:         true,
			IsAppLimited:    b.isAppLimited,
			TotalBytesSent:  b.totalBytesSent,
			TotalBytesAcked: b.totalBytesAcked,
			TotalBytesLost:  b.totalBytesLost,
			BytesInFlight:   priorInFlight + bytes,
		},
	})
}

func (b *BandwidthSampler) OnCongestionEvent(
	ackTime time.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
	maxBandwidth Bandwidth,
	estBandwidthUpperBound Bandwidth,
	roundTripCount RoundTripCount,
) CongestionEventSample {
	eventSample := CongestionEventSample{
		SampleRTT: InfRTT,
	}

	bytesAckedBefore := b.totalBytesAcked
	bytesLostBefore := b.totalBytesLost

	var lastLostPacketSendState SendTimeState
	for _, p := range lostPackets {
		sendState := b.OnPacketLost(p.PacketNumber, p.BytesLost)
		if sendState.IsValid {
			lastLostPacketSendState = sendState
		}
	}
	eventSample.LastLostPacketSendState = lastLostPacketSendState
	eventSample.BytesLost = b.totalBytesLost - bytesLostBefore

	if len(ackedPackets) == 0 {
		eventSample.LastPacketSendState = lastLostPacketSendState
		return eventSample
	}

	var lastAckedPacketSendState SendTimeState
	var maxSendRate Bandwidth

	for _, p := range ackedPackets {
		sample := b.onPacketAcknowledged(ackTime, p.PacketNumber)
		if !sample.stateAtSend.IsValid {
			continue
		}
		lastAckedPacketSendState = sample.stateAtSend

		if sample.rtt > 0 {
			eventSample.SampleRTT = min(eventSample.SampleRTT, sample.rtt)
		}
		if sample.bandwidth > eventSample.SampleMaxBandwidth {
			eventSample.SampleMaxBandwidth = sample.bandwidth
			eventSample.SampleIsAppLimited = sample.stateAtSend.IsAppLimited
		}
		if sample.sendRate != InfBandwidth {
			maxSendRate = max(maxSendRate, sample.sendRate)
		}
		inflightSample := b.totalBytesAcked - lastAckedPacketSendState.TotalBytesAcked
		if inflightSample > eventSample.SampleMaxInflight {
			eventSample.SampleMaxInflight = inflightSample
		}
	}

	eventSample.BytesAcked = b.totalBytesAcked - bytesAckedBefore

	if !lastLostPacketSendState.IsValid {
		eventSample.LastPacketSendState = lastAckedPacketSendState
	} else if !lastAckedPacketSendState.IsValid {
		eventSample.LastPacketSendState = lastLostPacketSendState
	} else if lostPackets[len(lostPackets)-1].PacketNumber > ackedPackets[len(ackedPackets)-1].PacketNumber {
		eventSample.LastPacketSendState = lastLostPacketSendState
	} else {
		eventSample.LastPacketSendState = lastAckedPacketSendState
	}

	isNewMaxBandwidth := eventSample.SampleMaxBandwidth > maxBandwidth
	maxBandwidth = max(maxBandwidth, eventSample.SampleMaxBandwidth)
	if b.limitMaxAckHeightTrackerBySendRate {
		maxBandwidth = max(maxBandwidth, maxSendRate)
	}

	eventSample.ExtraAcked = b.onAckEventEnd(min(estBandwidthUpperBound, maxBandwidth), isNewMaxBandwidth, roundTripCount)
	return eventSample
}

func (b *BandwidthSampler) OnPacketLost(packetNumber congestion.PacketNumber, bytesLost congestion.ByteCount) (s SendTimeState) {
	b.totalBytesLost += bytesLost
	if sentPacket := b.connectionStateMap.GetEntry(packetNumber); sentPacket != nil {
		s = sentPacket.sendTimeState
		s.IsValid = true
	}
	return s
}

func (b *BandwidthSampler) OnPacketNeutered(packetNumber congestion.PacketNumber) {
	b.connectionStateMap.Remove(packetNumber, func(sentPacket connectionStateOnSentPacket) {
		b.totalBytesNeutered += sentPacket.size
	})
}

func (b *BandwidthSampler) OnAppLimited() {
	b.isAppLimited = true
	b.endOfAppLimitedPhase = b.lastSentPacket
}

func (b *BandwidthSampler) RemoveObsoletePackets(leastUnacked congestion.PacketNumber) {
	b.connectionStateMap.RemoveUpTo(leastUnacked)
}

func (b *BandwidthSampler) TotalBytesSent() congestion.ByteCount  { return b.totalBytesSent }
func (b *BandwidthSampler) TotalBytesLost() congestion.ByteCount  { return b.totalBytesLost }
func (b *BandwidthSampler) TotalBytesAcked() congestion.ByteCount { return b.totalBytesAcked }
func (b *BandwidthSampler) IsAppLimited() bool                    { return b.isAppLimited }
func (b *BandwidthSampler) EndOfAppLimitedPhase() congestion.PacketNumber {
	return b.endOfAppLimitedPhase
}

func (b *BandwidthSampler) chooseA0Point(totalBytesAcked congestion.ByteCount, a0 *ackPoint) bool {
	if b.a0Candidates.Empty() {
		return false
	}
	if b.a0Candidates.Len() == 1 {
		*a0 = *b.a0Candidates.Front()
		return true
	}
	for i := 1; i < b.a0Candidates.Len(); i++ {
		if b.a0Candidates.Offset(i).totalBytesAcked > totalBytesAcked {
			*a0 = *b.a0Candidates.Offset(i - 1)
			for j := 0; j < i-1; j++ {
				b.a0Candidates.PopFront()
			}
			return true
		}
	}
	*a0 = *b.a0Candidates.Back()
	for b.a0Candidates.Len() > 1 {
		b.a0Candidates.PopFront()
	}
	return true
}

func (b *BandwidthSampler) onPacketAcknowledged(ackTime time.Time, packetNumber congestion.PacketNumber) bandwidthSample {
	sample := bandwidthSample{sendRate: InfBandwidth}
	b.lastAckedPacket = packetNumber
	sentPacket := b.connectionStateMap.GetEntry(packetNumber)
	if sentPacket == nil {
		return sample
	}

	b.totalBytesAcked += sentPacket.size
	b.totalBytesSentAtLastAckedPacket = sentPacket.sendTimeState.TotalBytesSent
	b.lastAckedPacketSentTime = sentPacket.sentTime
	b.lastAckedPacketAckTime = ackTime
	if b.overestimateAvoidance {
		b.recentAckPoints.Update(ackTime, b.totalBytesAcked)
	}

	if b.isAppLimited {
		if b.endOfAppLimitedPhase == congestion.InvalidPacketNumber ||
			packetNumber > b.endOfAppLimitedPhase {
			b.isAppLimited = false
		}
	}

	if sentPacket.lastAckedPacketSentTime.IsZero() {
		return sample
	}

	sendRate := InfBandwidth
	if sentPacket.sentTime.After(sentPacket.lastAckedPacketSentTime) {
		sendRate = BandwidthFromDelta(
			sentPacket.sendTimeState.TotalBytesSent-sentPacket.totalBytesSentAtLastAckedPacket,
			sentPacket.sentTime.Sub(sentPacket.lastAckedPacketSentTime),
		)
	}

	var a0 ackPoint
	if b.overestimateAvoidance && b.chooseA0Point(sentPacket.sendTimeState.TotalBytesAcked, &a0) {
	} else {
		a0.ackTime = sentPacket.lastAckedPacketAckTime
		a0.totalBytesAcked = sentPacket.sendTimeState.TotalBytesAcked
	}

	if ackTime.Sub(a0.ackTime) <= 0 {
		return sample
	}

	ackRate := BandwidthFromDelta(b.totalBytesAcked-a0.totalBytesAcked, ackTime.Sub(a0.ackTime))
	sample.bandwidth = min(sendRate, ackRate)
	sample.rtt = ackTime.Sub(sentPacket.sentTime)
	sample.sendRate = sendRate
	sample.stateAtSend = sentPacket.sendTimeState
	sample.stateAtSend.IsValid = true
	return sample
}

func (b *BandwidthSampler) onAckEventEnd(
	bandwidthEstimate Bandwidth,
	isNewMaxBandwidth bool,
	roundTripCount RoundTripCount,
) congestion.ByteCount {
	newlyAckedBytes := b.totalBytesAcked - b.totalBytesAckedAfterLastAckEvent
	if newlyAckedBytes == 0 {
		return 0
	}
	b.totalBytesAckedAfterLastAckEvent = b.totalBytesAcked
	extraAcked := b.maxAckHeightTracker.Update(
		bandwidthEstimate,
		isNewMaxBandwidth,
		roundTripCount,
		b.lastSentPacket,
		b.lastAckedPacket,
		b.lastAckedPacketAckTime,
		newlyAckedBytes,
	)
	if b.overestimateAvoidance && extraAcked == 0 {
		b.a0Candidates.PushBack(*b.recentAckPoints.LessRecentPoint())
	}
	return extraAcked
}
