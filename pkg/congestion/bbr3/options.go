package bbr3

import "time"

// Options configures BBRv3 congestion control parameters.
// Zero values fall back to IETF draft-ietf-ccwg-bbr / Linux BBRv3 defaults.
type Options struct {
	LossThreshold        float64
	Beta                 float64
	Headroom             float64
	PacingMargin         float64
	StartupFullLossCount uint64
	EnableECN            bool
	MinRTTExpiry         time.Duration
	ProbeRTTInterval     time.Duration
	ProbeRTTDuration     time.Duration
}

// DefaultOptions returns BBRv3 parameters tuned for proxied public-internet links.
// LossThreshold is set to 4% (instead of the 2% draft default) so shallow-buffer
// overflow protection and CUBIC fairness remain intact while avoiding throughput
// cliffs under 1%-2% non-congestion cross-border random packet loss.
func DefaultOptions() Options {
	return Options{
		LossThreshold:        0.04,
		Beta:                 0.70,
		Headroom:             0.15,
		PacingMargin:         0.01,
		StartupFullLossCount: 6,
		EnableECN:            false,
		MinRTTExpiry:         10 * time.Second,
		ProbeRTTInterval:     5 * time.Second,
		ProbeRTTDuration:     200 * time.Millisecond,
	}
}

func (o Options) withDefaults() Options {
	d := DefaultOptions()
	if o.LossThreshold <= 0 || o.LossThreshold >= 1 {
		o.LossThreshold = d.LossThreshold
	}
	if o.Beta <= 0 || o.Beta >= 1 {
		o.Beta = d.Beta
	}
	if o.Headroom <= 0 || o.Headroom >= 0.5 {
		o.Headroom = d.Headroom
	}
	if o.PacingMargin < 0 || o.PacingMargin >= 0.25 {
		o.PacingMargin = d.PacingMargin
	}
	if o.StartupFullLossCount == 0 {
		o.StartupFullLossCount = d.StartupFullLossCount
	}
	if o.MinRTTExpiry <= 0 {
		o.MinRTTExpiry = d.MinRTTExpiry
	}
	if o.ProbeRTTInterval <= 0 {
		o.ProbeRTTInterval = d.ProbeRTTInterval
	}
	if o.ProbeRTTDuration <= 0 {
		o.ProbeRTTDuration = d.ProbeRTTDuration
	}
	return o
}
