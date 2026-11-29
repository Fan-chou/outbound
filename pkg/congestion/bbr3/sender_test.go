package bbr3

import (
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pkg/congestion/sampler"
	"github.com/olicesx/quic-go/congestion"
)

type simClock struct {
	now time.Time
}

func (c *simClock) Now() time.Time { return c.now }

type simRTT struct {
	minRTT    time.Duration
	latestRTT time.Duration
	srtt      time.Duration
}

func (r *simRTT) MinRTT() time.Duration        { return r.minRTT }
func (r *simRTT) LatestRTT() time.Duration     { return r.latestRTT }
func (r *simRTT) SmoothedRTT() time.Duration   { return r.srtt }
func (r *simRTT) MeanDeviation() time.Duration { return 0 }
func (r *simRTT) MaxAckDelay() time.Duration   { return 0 }
func (r *simRTT) PTO(bool) time.Duration       { return 3 * r.srtt }
func (r *simRTT) UpdateRTT(d, _ time.Duration) {
	r.latestRTT = d
	if r.minRTT == 0 || d < r.minRTT {
		r.minRTT = d
	}
	if r.srtt == 0 {
		r.srtt = d
	} else {
		r.srtt = (7*r.srtt + d) / 8
	}
}
func (r *simRTT) SetMaxAckDelay(time.Duration) {}
func (r *simRTT) SetInitialRTT(d time.Duration) {
	r.minRTT, r.latestRTT, r.srtt = d, d, d
}

func TestSenderBidirectionalMTUAndQuiescence(t *testing.T) {
	clk := &simClock{now: time.Unix(100, 0)}
	s := NewSender(clk, 1200)
	s.SetRTTStatsProvider(&simRTT{minRTT: 50 * time.Millisecond, srtt: 50 * time.Millisecond})

	// Non-AppData send updates pacer/bytesInFlight without polluting AppData sampler.
	s.OnPacketSentDetail(clk.now, 1200, congestion.PacketSpaceInitial, 0, 1200, true)
	if s.lastSentPacket != congestion.InvalidPacketNumber {
		t.Fatalf("Initial packet mutated AppData lastSentPacket: %d", s.lastSentPacket)
	}

	// AppData send from priorInFlight==0 sets exitingQuiescence.
	s.OnPacketSentDetail(clk.now, 1200, congestion.PacketSpaceApplicationData, 0, 1200, true)
	if !s.exitingQuiescence {
		t.Fatal("expected exitingQuiescence on send from priorInFlight==0")
	}

	// Bidirectional MTU update must succeed without panic.
	s.SetMaxDatagramSize(1452)
	if s.minCongestionWindow != 4*1452 {
		t.Fatalf("minCwnd=%d want %d", s.minCongestionWindow, 4*1452)
	}
	s.SetMaxDatagramSize(1200)
	if s.minCongestionWindow != 4*1200 {
		t.Fatalf("minCwnd=%d want %d", s.minCongestionWindow, 4*1200)
	}

	// Neutered packet is removed cleanly.
	s.OnPacketNeutered(0)
	if s.sampler.TotalBytesSent() != 1200 {
		t.Fatalf("totalBytesSent=%d want 1200", s.sampler.TotalBytesSent())
	}
}

func TestSenderProbeRTTWindowAndExit(t *testing.T) {
	clk := &simClock{now: time.Unix(200, 0)}
	s := NewSender(clk, 1200)
	s.SetRTTStatsProvider(&simRTT{minRTT: 160 * time.Millisecond, srtt: 160 * time.Millisecond})
	s.model.minRTT = 160 * time.Millisecond
	s.model.minRTTTimestamp = clk.now
	s.model.probeRTTMinDelay = 160 * time.Millisecond
	s.model.probeRTTMinDelayStamp = clk.now
	s.model.maxBandwidth.Update(sampler.Bandwidth(250000)*sampler.BytesPerSecond, 0)
	s.congestionWindow = 80000
	s.isAtFullBandwidth = true
	s.mode = ModeProbeRTT

	if got := s.GetCongestionWindow(); got != 20000 {
		t.Fatalf("probe_rtt cwnd = %d, want 20000 (0.5*BDP)", got)
	}
	s.bytesInFlight = 20000
	s.maybeEnterOrExitProbeRTT(clk.now, false, false)
	if s.exitProbeRTTAt.IsZero() {
		t.Fatal("probe_rtt did not arm exit timer")
	}
	s.maybeEnterOrExitProbeRTT(clk.now.Add(s.opts.ProbeRTTDuration+time.Millisecond), true, false)
	if s.mode != ModeProbeBW || s.probeBWPhase != ProbeBWDown {
		t.Fatalf("after probe_rtt exit got mode=%s phase=%s, want probe_bw/down", s.mode, s.probeBWPhase)
	}
}

func TestSenderShallowBufferSimulationConvergesWithLowLoss(t *testing.T) {
	const (
		mss             = congestion.ByteCount(1200)
		bottleneckBps   = 12_500_000 // 100 Mbps
		baseRTT         = 100 * time.Millisecond
		bdp             = congestion.ByteCount(bottleneckBps * baseRTT / time.Second) // 1.25 MB
		shallowQueueCap = bdp / 2                                                     // 0.5x BDP
	)

	clk := &simClock{now: time.Unix(1000, 0)}
	rtt := &simRTT{}
	s := NewSender(clk, mss)
	s.SetRTTStatsProvider(rtt)
	s.SetApplicationLimited(false)

	type inflightPkt struct {
		pn       congestion.PacketNumber
		size     congestion.ByteCount
		sendTime time.Time
		ackTime  time.Time
		dropped  bool
	}

	var (
		nextPN         congestion.PacketNumber
		inFlight       congestion.ByteCount
		queueBytes     congestion.ByteCount
		lastQueueTime  = clk.now
		pending        []inflightPkt
		totalSent      int
		totalDropped   int
		steadySent     int
		steadyDropped  int
		steadyAckBytes congestion.ByteCount
		seenPhases     = map[ProbeBWPhase]bool{}
	)

	drainQueue := func(t time.Time) {
		dt := t.Sub(lastQueueTime)
		if dt > 0 {
			drained := congestion.ByteCount(float64(bottleneckBps) * dt.Seconds())
			if drained >= queueBytes {
				queueBytes = 0
			} else {
				queueBytes -= drained
			}
			lastQueueTime = t
		}
	}

	simStart := clk.now
	simDuration := 8 * time.Second
	steadyStart := simStart.Add(2 * time.Second)
	step := time.Millisecond

	for clk.now.Sub(simStart) < simDuration {
		clk.now = clk.now.Add(step)
		drainQueue(clk.now)

		// Process due ACKs and detect losses for packets older than the acked wave.
		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		var largestAcked congestion.PacketNumber = congestion.InvalidPacketNumber
		for i := range pending {
			if !pending[i].dropped && !pending[i].ackTime.After(clk.now) {
				if pending[i].pn > largestAcked {
					largestAcked = pending[i].pn
				}
			}
		}

		priorInFlight := inFlight
		kept := pending[:0]
		for _, p := range pending {
			if !p.dropped && !p.ackTime.After(clk.now) {
				acked = append(acked, congestion.AckedPacketInfo{
					PacketNumber: p.pn,
					BytesAcked:   p.size,
				})
				rtt.UpdateRTT(clk.now.Sub(p.sendTime), 0)
				inFlight -= p.size
				if !clk.now.Before(steadyStart) {
					steadyAckBytes += p.size
				}
				continue
			}
			if p.dropped && largestAcked != congestion.InvalidPacketNumber && largestAcked >= p.pn+3 {
				lost = append(lost, congestion.LostPacketInfo{
					PacketNumber: p.pn,
					BytesLost:    p.size,
				})
				inFlight -= p.size
				continue
			}
			kept = append(kept, p)
		}
		pending = kept

		if len(acked) > 0 || len(lost) > 0 {
			leastUnacked := congestion.InvalidPacketNumber
			if len(pending) > 0 {
				leastUnacked = pending[0].pn
			}
			ev := congestion.CongestionEventDetail{
				Space:           congestion.PacketSpaceApplicationData,
				EventTime:       clk.now,
				PriorInFlight:   priorInFlight,
				CurrentInFlight: inFlight,
				LeastUnacked:    leastUnacked,
				AckedPackets:    acked,
				LostPackets:     lost,
			}
			prevMode := s.mode
			s.OnCongestionEventDetail(&ev)
			if s.mode != prevMode {
				t.Logf("t=%v round=%d transition %s->%s phase=%s cwnd=%d bwHi=%.2f inflightHi=%d inflightLo=%d lostInRound=%d",
					clk.now.Sub(simStart), s.roundTripCount, prevMode, s.mode, s.probeBWPhase, s.congestionWindow,
					float64(s.model.maxBandwidthEstimate())/1e6, s.model.inflightHi, s.model.inflightLo, s.model.bytesLostInRound)
			}
			if s.mode == ModeProbeBW {
				seenPhases[s.probeBWPhase] = true
			}
		}

		// Send packets while cwnd and pacer allow.
		for s.CanSend(inFlight) && s.HasPacingBudget(clk.now) {
			drainQueue(clk.now)
			pn := nextPN
			nextPN++
			inFlight += mss
			s.OnPacketSentDetail(clk.now, inFlight, congestion.PacketSpaceApplicationData, pn, mss, true)
			totalSent++
			if !clk.now.Before(steadyStart) {
				steadySent++
			}
			if queueBytes+mss > shallowQueueCap {
				totalDropped++
				if !clk.now.Before(steadyStart) {
					steadyDropped++
				}
				pending = append(pending, inflightPkt{
					pn:       pn,
					size:     mss,
					sendTime: clk.now,
					dropped:  true,
				})
			} else {
				queueBytes += mss
				qDelay := time.Duration(float64(queueBytes) / float64(bottleneckBps) * float64(time.Second))
				pending = append(pending, inflightPkt{
					pn:       pn,
					size:     mss,
					sendTime: clk.now,
					ackTime:  clk.now.Add(baseRTT + qDelay),
				})
			}
		}
	}

	if !s.isAtFullBandwidth {
		t.Fatal("BBRv3 never exited STARTUP")
	}
	if !seenPhases[ProbeBWDown] || !seenPhases[ProbeBWCruise] {
		t.Fatalf("expected PROBE_BW down and cruise phases, saw %v", seenPhases)
	}
	steadyLossRate := float64(steadyDropped) / float64(max(steadySent, 1))
	steadyThroughput := float64(steadyAckBytes) / 6.0
	t.Logf("shallow-buffer sim: totalSent=%d totalDropped=%d steadyLoss=%.2f%% steadyThroughput=%.2f MB/s inflightHi=%d",
		totalSent, totalDropped, steadyLossRate*100, steadyThroughput/1e6, s.model.inflightHi)
	if steadyLossRate > 0.03 {
		t.Fatalf("steady-state loss rate too high on 0.5xBDP shallow buffer: %.2f%%", steadyLossRate*100)
	}
	if s.model.baselineLossRate >= minBaselineLossActive {
		t.Fatalf("shallow-buffer congestion polluted baselineLossRate=%.4f (want < %.4f)", s.model.baselineLossRate, minBaselineLossActive)
	}
	if steadyThroughput < float64(bottleneckBps)*0.70 {
		t.Fatalf("steady-state throughput too low: %.2f MB/s (bottleneck %.2f MB/s)",
			steadyThroughput/1e6, float64(bottleneckBps)/1e6)
	}
	state := s.DatagramSendState()
	if state["algorithm"] != "bbr3" {
		t.Fatalf("DatagramSendState algorithm = %v, want bbr3", state["algorithm"])
	}
}

func TestSenderECNAlphaTrackingAndOptInResponse(t *testing.T) {
	clk := &simClock{now: time.Unix(300, 0)}
	opts := DefaultOptions()
	opts.EnableECN = true
	s := NewSender(clk, 1200, opts)
	s.SetRTTStatsProvider(&simRTT{minRTT: 40 * time.Millisecond, srtt: 40 * time.Millisecond})
	s.isAtFullBandwidth = true
	s.enterProbeBWUp(clk.now)
	s.model.maxBandwidth.Update(sampler.Bandwidth(10_000_000)*sampler.BytesPerSecond, 0)

	s.OnPacketSentDetail(clk.now, 1200, congestion.PacketSpaceApplicationData, 1, 1200, true)
	ev := congestion.CongestionEventDetail{
		Space:           congestion.PacketSpaceApplicationData,
		EventTime:       clk.now.Add(40 * time.Millisecond),
		PriorInFlight:   24000,
		CurrentInFlight: 22800,
		LeastUnacked:    2,
		AckedPackets:    []congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}},
		ECN:             congestion.ECNDelta{ECT0: 2, ECNCE: 8, Valid: true},
	}
	s.OnCongestionEventDetail(&ev)
	if s.probeBWPhase != ProbeBWDown {
		t.Fatalf("expected ECN >= 50%% in PROBE_UP to transition to PROBE_DOWN, got %s", s.probeBWPhase)
	}
	if s.model.inflightHi == infByteCount {
		t.Fatal("expected ECN congestion to anchor inflightHi")
	}
	if s.model.ecnAlpha <= 0 {
		t.Fatalf("expected positive ecnAlpha, got %v", s.model.ecnAlpha)
	}
}

func TestSenderRandomLossProfile(t *testing.T) {
	for _, tc := range []struct {
		name              string
		lossRate          float64
		minMbps           float64
		expectAdaptiveEst bool
	}{
		{"0.5pct", 0.005, 80.0, false},
		{"1.0pct", 0.010, 75.0, false},
		{"2.0pct", 0.020, 65.0, false},
		{"5.0pct", 0.050, 50.0, true},
		{"8.0pct", 0.080, 40.0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const (
				mss           = congestion.ByteCount(1200)
				bottleneckBps = 12_500_000 // 100 Mbps
				baseRTT       = 150 * time.Millisecond
				bdp           = congestion.ByteCount(bottleneckBps * baseRTT / time.Second)
			)

			clk := &simClock{now: time.Unix(2000, 0)}
			rtt := &simRTT{}
			s := NewSender(clk, mss)
			s.SetRTTStatsProvider(rtt)
			s.SetApplicationLimited(false)

			type inflightPkt struct {
				pn       congestion.PacketNumber
				size     congestion.ByteCount
				sendTime time.Time
				ackTime  time.Time
				dropped  bool
			}

			var (
				nextPN         congestion.PacketNumber
				inFlight       congestion.ByteCount
				queueBytes     congestion.ByteCount
				lastQueueTime  = clk.now
				pending        []inflightPkt
				steadyAckBytes congestion.ByteCount
				rng            uint64 = 0x9e3779b97f4a7c15
			)
			nextRand := func() float64 {
				rng ^= rng << 13
				rng ^= rng >> 7
				rng ^= rng << 17
				return float64(rng%10000) / 10000.0
			}

			drainQueue := func(t time.Time) {
				dt := t.Sub(lastQueueTime)
				if dt > 0 {
					drained := congestion.ByteCount(float64(bottleneckBps) * dt.Seconds())
					if drained >= queueBytes {
						queueBytes = 0
					} else {
						queueBytes -= drained
					}
					lastQueueTime = t
				}
			}

			simStart := clk.now
			steadyStart := simStart.Add(3 * time.Second)
			for clk.now.Sub(simStart) < 10*time.Second {
				clk.now = clk.now.Add(time.Millisecond)
				drainQueue(clk.now)

				var acked []congestion.AckedPacketInfo
				var lost []congestion.LostPacketInfo
				var largestAcked congestion.PacketNumber = congestion.InvalidPacketNumber
				for i := range pending {
					if !pending[i].dropped && !pending[i].ackTime.After(clk.now) && pending[i].pn > largestAcked {
						largestAcked = pending[i].pn
					}
				}
				priorInFlight := inFlight
				kept := pending[:0]
				for _, p := range pending {
					if !p.dropped && !p.ackTime.After(clk.now) {
						acked = append(acked, congestion.AckedPacketInfo{PacketNumber: p.pn, BytesAcked: p.size})
						rtt.UpdateRTT(clk.now.Sub(p.sendTime), 0)
						inFlight -= p.size
						if !clk.now.Before(steadyStart) {
							steadyAckBytes += p.size
						}
						continue
					}
					if p.dropped && largestAcked != congestion.InvalidPacketNumber && largestAcked >= p.pn+3 {
						lost = append(lost, congestion.LostPacketInfo{PacketNumber: p.pn, BytesLost: p.size})
						inFlight -= p.size
						continue
					}
					kept = append(kept, p)
				}
				pending = kept

				if len(acked) > 0 || len(lost) > 0 {
					leastUnacked := congestion.InvalidPacketNumber
					if len(pending) > 0 {
						leastUnacked = pending[0].pn
					}
					ev := congestion.CongestionEventDetail{
						Space:           congestion.PacketSpaceApplicationData,
						EventTime:       clk.now,
						PriorInFlight:   priorInFlight,
						CurrentInFlight: inFlight,
						LeastUnacked:    leastUnacked,
						AckedPackets:    acked,
						LostPackets:     lost,
					}
					s.OnCongestionEventDetail(&ev)
				}

				for s.CanSend(inFlight) && s.HasPacingBudget(clk.now) {
					drainQueue(clk.now)
					pn := nextPN
					nextPN++
					inFlight += mss
					s.OnPacketSentDetail(clk.now, inFlight, congestion.PacketSpaceApplicationData, pn, mss, true)
					if nextRand() < tc.lossRate || queueBytes+mss > 2*bdp {
						pending = append(pending, inflightPkt{pn: pn, size: mss, sendTime: clk.now, dropped: true})
					} else {
						queueBytes += mss
						qDelay := time.Duration(float64(queueBytes) / float64(bottleneckBps) * float64(time.Second))
						pending = append(pending, inflightPkt{pn: pn, size: mss, sendTime: clk.now, ackTime: clk.now.Add(baseRTT + qDelay)})
					}
				}
			}

			steadyMbps := float64(steadyAckBytes) * 8.0 / 7.0 / 1e6
			t.Logf("%s random-loss sim: steadyGoodput=%.2f Mbps bwHi=%.2f Mbps baselineLoss=%.4f effThresh=%.4f inflightHi=%d inflightLo=%d mode=%s phase=%s",
				tc.name, steadyMbps, float64(s.model.maxBandwidthEstimate())/1e6, s.model.baselineLossRate, s.model.effectiveLossThreshold(), s.model.inflightHi, s.model.inflightLo, s.mode, s.probeBWPhase)
			if steadyMbps < tc.minMbps {
				t.Fatalf("%s random-loss goodput = %.2f Mbps, want >= %.2f Mbps", tc.name, steadyMbps, tc.minMbps)
			}
			if float64(s.model.maxBandwidthEstimate())/1e6 < 80.0 {
				t.Fatalf("%s random-loss bwHi collapsed to %.2f Mbps, want >= 80 Mbps", tc.name, float64(s.model.maxBandwidthEstimate())/1e6)
			}
			if tc.expectAdaptiveEst && s.model.baselineLossRate < minBaselineLossActive {
				t.Fatalf("%s expected adaptive baselineLossRate >= %.4f, got %.4f", tc.name, minBaselineLossActive, s.model.baselineLossRate)
			}
		})
	}
}

func TestSenderBaselineLossDecaysWhenLinkClears(t *testing.T) {
	const (
		mss           = congestion.ByteCount(1200)
		bottleneckBps = 12_500_000 // 100 Mbps
		baseRTT       = 100 * time.Millisecond
		bdp           = congestion.ByteCount(bottleneckBps * baseRTT / time.Second)
	)

	clk := &simClock{now: time.Unix(4000, 0)}
	rtt := &simRTT{}
	s := NewSender(clk, mss)
	s.SetRTTStatsProvider(rtt)
	s.SetApplicationLimited(false)

	type inflightPkt struct {
		pn       congestion.PacketNumber
		size     congestion.ByteCount
		sendTime time.Time
		ackTime  time.Time
		dropped  bool
	}

	var (
		nextPN        congestion.PacketNumber
		inFlight      congestion.ByteCount
		queueBytes    congestion.ByteCount
		lastQueueTime = clk.now
		pending       []inflightPkt
		peakBaseline  float64
		rng           uint64 = 0x517cc1b727220a95
	)
	nextRand := func() float64 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return float64(rng%10000) / 10000.0
	}

	drainQueue := func(t time.Time) {
		dt := t.Sub(lastQueueTime)
		if dt > 0 {
			drained := congestion.ByteCount(float64(bottleneckBps) * dt.Seconds())
			if drained >= queueBytes {
				queueBytes = 0
			} else {
				queueBytes -= drained
			}
			lastQueueTime = t
		}
	}

	simStart := clk.now
	for clk.now.Sub(simStart) < 12*time.Second {
		clk.now = clk.now.Add(time.Millisecond)
		drainQueue(clk.now)
		elapsed := clk.now.Sub(simStart)
		lossRate := 0.05
		if elapsed >= 8*time.Second {
			lossRate = 0.0
		}

		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		var largestAcked congestion.PacketNumber = congestion.InvalidPacketNumber
		for i := range pending {
			if !pending[i].dropped && !pending[i].ackTime.After(clk.now) && pending[i].pn > largestAcked {
				largestAcked = pending[i].pn
			}
		}
		priorInFlight := inFlight
		kept := pending[:0]
		for _, p := range pending {
			if !p.dropped && !p.ackTime.After(clk.now) {
				acked = append(acked, congestion.AckedPacketInfo{PacketNumber: p.pn, BytesAcked: p.size})
				rtt.UpdateRTT(clk.now.Sub(p.sendTime), 0)
				inFlight -= p.size
				continue
			}
			if p.dropped && ((largestAcked != congestion.InvalidPacketNumber && largestAcked >= p.pn+3) || clk.now.Sub(p.sendTime) >= 2*baseRTT) {
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: p.pn, BytesLost: p.size})
				inFlight -= p.size
				continue
			}
			kept = append(kept, p)
		}
		pending = kept

		if len(acked) > 0 || len(lost) > 0 {
			leastUnacked := congestion.InvalidPacketNumber
			if len(pending) > 0 {
				leastUnacked = pending[0].pn
			}
			ev := congestion.CongestionEventDetail{
				Space:           congestion.PacketSpaceApplicationData,
				EventTime:       clk.now,
				PriorInFlight:   priorInFlight,
				CurrentInFlight: inFlight,
				LeastUnacked:    leastUnacked,
				AckedPackets:    acked,
				LostPackets:     lost,
			}
			s.OnCongestionEventDetail(&ev)
			if s.model.baselineLossRate > peakBaseline {
				peakBaseline = s.model.baselineLossRate
			}
		}

		for s.CanSend(inFlight) && s.HasPacingBudget(clk.now) {
			drainQueue(clk.now)
			pn := nextPN
			nextPN++
			inFlight += mss
			s.OnPacketSentDetail(clk.now, inFlight, congestion.PacketSpaceApplicationData, pn, mss, true)
			if nextRand() < lossRate || queueBytes+mss > 2*bdp {
				pending = append(pending, inflightPkt{pn: pn, size: mss, sendTime: clk.now, dropped: true})
			} else {
				queueBytes += mss
				qDelay := time.Duration(float64(queueBytes) / float64(bottleneckBps) * float64(time.Second))
				pending = append(pending, inflightPkt{pn: pn, size: mss, sendTime: clk.now, ackTime: clk.now.Add(baseRTT + qDelay)})
			}
		}
	}

	t.Logf("loss-decay sim: peakBaseline=%.4f finalBaseline=%.4f finalEffThresh=%.4f",
		peakBaseline, s.model.baselineLossRate, s.model.effectiveLossThreshold())
	if peakBaseline < minBaselineLossActive {
		t.Fatalf("expected peakBaseline >= %.4f during 5%% random loss, got %.4f", minBaselineLossActive, peakBaseline)
	}
	if s.model.baselineLossRate >= minBaselineLossActive {
		t.Fatalf("expected baselineLossRate to decay below %.4f on clean link, got %.4f", minBaselineLossActive, s.model.baselineLossRate)
	}
	if s.model.effectiveLossThreshold() != s.opts.LossThreshold {
		t.Fatalf("expected effectiveLossThreshold to return to %.4f, got %.4f", s.opts.LossThreshold, s.model.effectiveLossThreshold())
	}
}

func TestSenderDynamicLossTransitions(t *testing.T) {
	const (
		mss           = congestion.ByteCount(1200)
		bottleneckBps = 12_500_000 // 100 Mbps
		baseRTT       = 120 * time.Millisecond
		bdp           = congestion.ByteCount(bottleneckBps * baseRTT / time.Second)
	)

	type lossWindow struct {
		name              string
		duration          time.Duration
		lossRate          float64
		minGoodputMbps    float64
		minBaselineAtEnd  float64
		maxBaselineAtEnd  float64
	}
	windows := []lossWindow{
		{name: "clean_initial", duration: 6 * time.Second, lossRate: 0.00, minGoodputMbps: 80.0, maxBaselineAtEnd: minBaselineLossActive},
		{name: "spike_5pct", duration: 8 * time.Second, lossRate: 0.05, minGoodputMbps: 65.0, minBaselineAtEnd: 0.025},
		{name: "escalate_8pct", duration: 8 * time.Second, lossRate: 0.08, minGoodputMbps: 55.0, minBaselineAtEnd: 0.045},
		{name: "recover_clean", duration: 6 * time.Second, lossRate: 0.00, minGoodputMbps: 85.0, maxBaselineAtEnd: minBaselineLossActive},
	}

	clk := &simClock{now: time.Unix(5000, 0)}
	rtt := &simRTT{}
	s := NewSender(clk, mss)
	s.SetRTTStatsProvider(rtt)
	s.SetApplicationLimited(false)

	type inflightPkt struct {
		pn       congestion.PacketNumber
		size     congestion.ByteCount
		sendTime time.Time
		ackTime  time.Time
		dropped  bool
	}

	var (
		nextPN        congestion.PacketNumber
		inFlight      congestion.ByteCount
		queueBytes    congestion.ByteCount
		lastQueueTime = clk.now
		pending       []inflightPkt
		rng           uint64 = 0x243f6a8885a308d3
	)
	nextRand := func() float64 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return float64(rng%10000) / 10000.0
	}

	drainQueue := func(t time.Time) {
		dt := t.Sub(lastQueueTime)
		if dt > 0 {
			drained := congestion.ByteCount(float64(bottleneckBps) * dt.Seconds())
			if drained >= queueBytes {
				queueBytes = 0
			} else {
				queueBytes -= drained
			}
			lastQueueTime = t
		}
	}

	for _, w := range windows {
		winStart := clk.now
		var winAckBytes congestion.ByteCount
		for clk.now.Sub(winStart) < w.duration {
			clk.now = clk.now.Add(time.Millisecond)
			drainQueue(clk.now)

			var acked []congestion.AckedPacketInfo
			var lost []congestion.LostPacketInfo
			var largestAcked congestion.PacketNumber = congestion.InvalidPacketNumber
			for i := range pending {
				if !pending[i].dropped && !pending[i].ackTime.After(clk.now) && pending[i].pn > largestAcked {
					largestAcked = pending[i].pn
				}
			}
			priorInFlight := inFlight
			kept := pending[:0]
			for _, p := range pending {
				if !p.dropped && !p.ackTime.After(clk.now) {
					acked = append(acked, congestion.AckedPacketInfo{PacketNumber: p.pn, BytesAcked: p.size})
					rtt.UpdateRTT(clk.now.Sub(p.sendTime), 0)
					inFlight -= p.size
					winAckBytes += p.size
					continue
				}
				if p.dropped && largestAcked != congestion.InvalidPacketNumber && largestAcked >= p.pn+3 {
					lost = append(lost, congestion.LostPacketInfo{PacketNumber: p.pn, BytesLost: p.size})
					inFlight -= p.size
					continue
				}
				kept = append(kept, p)
			}
			pending = kept

			if len(acked) > 0 || len(lost) > 0 {
				leastUnacked := congestion.InvalidPacketNumber
				if len(pending) > 0 {
					leastUnacked = pending[0].pn
				}
				ev := congestion.CongestionEventDetail{
					Space:           congestion.PacketSpaceApplicationData,
					EventTime:       clk.now,
					PriorInFlight:   priorInFlight,
					CurrentInFlight: inFlight,
					LeastUnacked:    leastUnacked,
					AckedPackets:    acked,
					LostPackets:     lost,
				}
				s.OnCongestionEventDetail(&ev)
			}

			for s.CanSend(inFlight) && s.HasPacingBudget(clk.now) {
				drainQueue(clk.now)
				pn := nextPN
				nextPN++
				inFlight += mss
				s.OnPacketSentDetail(clk.now, inFlight, congestion.PacketSpaceApplicationData, pn, mss, true)
				if nextRand() < w.lossRate || queueBytes+mss > 2*bdp {
					pending = append(pending, inflightPkt{pn: pn, size: mss, sendTime: clk.now, dropped: true})
				} else {
					queueBytes += mss
					qDelay := time.Duration(float64(queueBytes) / float64(bottleneckBps) * float64(time.Second))
					pending = append(pending, inflightPkt{pn: pn, size: mss, sendTime: clk.now, ackTime: clk.now.Add(baseRTT + qDelay)})
				}
			}
		}

		mbps := float64(winAckBytes) * 8.0 / w.duration.Seconds() / 1e6
		t.Logf("dynamic-loss window %-14s (loss=%.0f%%): goodput=%.2f Mbps bwHi=%.2f Mbps baselineLoss=%.4f effThresh=%.4f inflightHi=%d mode=%s phase=%s",
			w.name, w.lossRate*100, mbps, float64(s.model.maxBandwidthEstimate())/1e6,
			s.model.baselineLossRate, s.model.effectiveLossThreshold(), s.model.inflightHi, s.mode, s.probeBWPhase)
		if mbps < w.minGoodputMbps {
			t.Fatalf("window %s goodput = %.2f Mbps, want >= %.2f Mbps", w.name, mbps, w.minGoodputMbps)
		}
		if w.minBaselineAtEnd > 0 && s.model.baselineLossRate < w.minBaselineAtEnd {
			t.Fatalf("window %s baselineLossRate = %.4f, want >= %.4f", w.name, s.model.baselineLossRate, w.minBaselineAtEnd)
		}
		if w.maxBaselineAtEnd > 0 && s.model.baselineLossRate >= w.maxBaselineAtEnd {
			t.Fatalf("window %s baselineLossRate = %.4f, want < %.4f", w.name, s.model.baselineLossRate, w.maxBaselineAtEnd)
		}
	}
	if s.model.effectiveLossThreshold() != s.opts.LossThreshold {
		t.Fatalf("after recovery effectiveLossThreshold = %.4f, want %.4f", s.model.effectiveLossThreshold(), s.opts.LossThreshold)
	}
}

func TestSenderBandwidthStepDownAndRecovery(t *testing.T) {
	const (
		mss     = congestion.ByteCount(1200)
		baseRTT = 120 * time.Millisecond
	)
	clk := &simClock{now: time.Unix(3000, 0)}
	rtt := &simRTT{}
	s := NewSender(clk, mss)
	s.SetRTTStatsProvider(rtt)
	s.SetApplicationLimited(false)

	type inflightPkt struct {
		pn       congestion.PacketNumber
		size     congestion.ByteCount
		sendTime time.Time
		ackTime  time.Time
		dropped  bool
	}

	var (
		nextPN        congestion.PacketNumber
		inFlight      congestion.ByteCount
		queueBytes    congestion.ByteCount
		lastQueueTime = clk.now
		pending       []inflightPkt
		winBytes      [3]congestion.ByteCount
	)

	simStart := clk.now
	linkAt := func(elapsed time.Duration) (bps float64, qCap congestion.ByteCount) {
		if elapsed < 8*time.Second {
			return 12_500_000, 1_000_000 // 100 Mbps, 1 MB
		}
		if elapsed < 16*time.Second {
			return 2_500_000, 200_000 // 20 Mbps, 200 KB
		}
		return 12_500_000, 1_000_000 // recover to 100 Mbps, 1 MB
	}

	drainQueue := func(t time.Time, bps float64) {
		dt := t.Sub(lastQueueTime)
		if dt > 0 {
			drained := congestion.ByteCount(bps * dt.Seconds())
			if drained >= queueBytes {
				queueBytes = 0
			} else {
				queueBytes -= drained
			}
			lastQueueTime = t
		}
	}

	for clk.now.Sub(simStart) < 24*time.Second {
		clk.now = clk.now.Add(time.Millisecond)
		elapsed := clk.now.Sub(simStart)
		bps, qCap := linkAt(elapsed)
		drainQueue(clk.now, bps)

		var acked []congestion.AckedPacketInfo
		var lost []congestion.LostPacketInfo
		var largestAcked congestion.PacketNumber = congestion.InvalidPacketNumber
		for i := range pending {
			if !pending[i].dropped && !pending[i].ackTime.After(clk.now) && pending[i].pn > largestAcked {
				largestAcked = pending[i].pn
			}
		}
		priorInFlight := inFlight
		kept := pending[:0]
		winIdx := int(elapsed / (8 * time.Second))
		if winIdx > 2 {
			winIdx = 2
		}
		for _, p := range pending {
			if !p.dropped && !p.ackTime.After(clk.now) {
				acked = append(acked, congestion.AckedPacketInfo{PacketNumber: p.pn, BytesAcked: p.size})
				rtt.UpdateRTT(clk.now.Sub(p.sendTime), 0)
				inFlight -= p.size
				winBytes[winIdx] += p.size
				continue
			}
			if p.dropped && ((largestAcked != congestion.InvalidPacketNumber && largestAcked >= p.pn+3) || clk.now.Sub(p.sendTime) >= 2*baseRTT) {
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: p.pn, BytesLost: p.size})
				inFlight -= p.size
				continue
			}
			kept = append(kept, p)
		}
		pending = kept

		if len(acked) > 0 || len(lost) > 0 {
			leastUnacked := congestion.InvalidPacketNumber
			if len(pending) > 0 {
				leastUnacked = pending[0].pn
			}
			ev := congestion.CongestionEventDetail{
				Space:           congestion.PacketSpaceApplicationData,
				EventTime:       clk.now,
				PriorInFlight:   priorInFlight,
				CurrentInFlight: inFlight,
				LeastUnacked:    leastUnacked,
				AckedPackets:    acked,
				LostPackets:     lost,
			}
			s.OnCongestionEventDetail(&ev)
		}

		for s.CanSend(inFlight) && s.HasPacingBudget(clk.now) {
			drainQueue(clk.now, bps)
			pn := nextPN
			nextPN++
			inFlight += mss
			s.OnPacketSentDetail(clk.now, inFlight, congestion.PacketSpaceApplicationData, pn, mss, true)
			if queueBytes+mss > qCap {
				pending = append(pending, inflightPkt{pn: pn, size: mss, sendTime: clk.now, dropped: true})
			} else {
				queueBytes += mss
				qDelay := time.Duration(float64(queueBytes) / bps * float64(time.Second))
				pending = append(pending, inflightPkt{pn: pn, size: mss, sendTime: clk.now, ackTime: clk.now.Add(baseRTT + qDelay)})
			}
		}
	}

	w0 := float64(winBytes[0]) * 8.0 / 8.0 / 1e6
	w1 := float64(winBytes[1]) * 8.0 / 8.0 / 1e6
	w2 := float64(winBytes[2]) * 8.0 / 8.0 / 1e6
	t.Logf("step-bw sim (100M->20M->100M): [%.2f, %.2f, %.2f] Mbps", w0, w1, w2)
	if w2 < 50.0 {
		t.Fatalf("recovery window goodput = %.2f Mbps, want >= 50 Mbps", w2)
	}
}
