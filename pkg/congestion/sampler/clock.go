package sampler

import "time"

// Clock returns the current time.
type Clock interface {
	Now() time.Time
}

// DefaultClock implements Clock using the standard wall/monotonic clock.
type DefaultClock struct{}

var _ Clock = DefaultClock{}

func (DefaultClock) Now() time.Time {
	return time.Now()
}
