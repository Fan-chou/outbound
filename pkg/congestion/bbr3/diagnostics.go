package bbr3

import "github.com/daeuniverse/outbound/pkg/congestion/sampler"

// DatagramSendState returns a copied diagnostic snapshot for slow DATAGRAM
// observation on the QUIC send loop. No live references escape.
func (s *Sender) DatagramSendState() map[string]any {
	state := map[string]any{
		"algorithm":                  "bbr3",
		"mode":                       s.mode.String(),
		"probe_bw_phase":             s.probeBWPhase.String(),
		"pacing_bytes_per_second":    s.bandwidthForPacer(),
		"bandwidth_bytes_per_second": s.model.bandwidthEstimate() / sampler.BytesPerSecond,
		"bw_hi_bytes_per_second":     s.model.maxBandwidthEstimate() / sampler.BytesPerSecond,
		"pacing_budget_bytes":        s.pacer.Budget(s.clock.Now()),
		"max_datagram_size":          s.maxDatagramSize,
		"pacing_gain":                s.pacingGain,
		"extra_acked_bytes":          s.sampler.MaxAckHeight(),
		"ecn_alpha":                  s.model.ecnAlpha,
		"baseline_loss_rate":         s.model.baselineLossRate,
		"effective_loss_threshold":   s.model.effectiveLossThreshold(),
		"app_limited":                s.lastSampleIsAppLimited,
	}
	if s.model.bwLo != sampler.InfBandwidth {
		state["bw_lo_bytes_per_second"] = s.model.bwLo / sampler.BytesPerSecond
	}
	if s.model.inflightHi != infByteCount {
		state["inflight_hi_bytes"] = s.model.inflightHi
	}
	if s.model.inflightLo != infByteCount {
		state["inflight_lo_bytes"] = s.model.inflightLo
	}
	return state
}
