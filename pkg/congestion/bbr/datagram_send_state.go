package bbr

import "github.com/daeuniverse/outbound/pkg/congestion/sampler"

// DatagramSendState returns a copied diagnostic snapshot for slow DATAGRAM
// observation on the QUIC send loop. No live state escapes.
func (b *bbrSender) DatagramSendState() map[string]any {
	return map[string]any{
		"algorithm":                  "bbr",
		"mode":                       b.mode,
		"pacing_bytes_per_second":    b.bandwidthForPacer(),
		"bandwidth_bytes_per_second": b.bandwidthEstimate() / sampler.BytesPerSecond,
		"pacing_budget_bytes":        b.pacer.Budget(b.clock.Now()),
		"max_datagram_size":          b.maxDatagramSize,
		"pacing_gain":                b.pacingGain,
		"app_limited":                b.lastSampleIsAppLimited,
	}
}
