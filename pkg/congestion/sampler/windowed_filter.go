package sampler

import "golang.org/x/exp/constraints"

type WindowedFilterValue interface {
	any
}

type WindowedFilterTime interface {
	constraints.Integer | constraints.Float
}

type WindowedFilter[V WindowedFilterValue, T WindowedFilterTime] struct {
	windowLength T
	estimates    [3]filterEntry[V, T]
	comparator   func(V, V) int
}

type filterEntry[V WindowedFilterValue, T WindowedFilterTime] struct {
	sample V
	time   T
}

func MaxFilter[O constraints.Ordered](a, b O) int {
	if a > b {
		return 1
	}
	if a < b {
		return -1
	}
	return 0
}

func MinFilter[O constraints.Ordered](a, b O) int {
	if a < b {
		return 1
	}
	if a > b {
		return -1
	}
	return 0
}

func NewWindowedFilter[V WindowedFilterValue, T WindowedFilterTime](windowLength T, comparator func(V, V) int) *WindowedFilter[V, T] {
	return &WindowedFilter[V, T]{
		windowLength: windowLength,
		comparator:   comparator,
	}
}

func (f *WindowedFilter[V, T]) SetWindowLength(windowLength T) {
	f.windowLength = windowLength
}

func (f *WindowedFilter[V, T]) GetBest() V {
	return f.estimates[0].sample
}

func (f *WindowedFilter[V, T]) GetSecondBest() V {
	return f.estimates[1].sample
}

func (f *WindowedFilter[V, T]) GetThirdBest() V {
	return f.estimates[2].sample
}

func (f *WindowedFilter[V, T]) Update(newSample V, newTime T) {
	var zero V
	if f.comparator(f.estimates[0].sample, zero) == 0 ||
		f.comparator(newSample, f.estimates[0].sample) >= 0 ||
		newTime-f.estimates[2].time > f.windowLength {
		f.Reset(newSample, newTime)
		return
	}

	if f.comparator(newSample, f.estimates[1].sample) >= 0 {
		f.estimates[1] = filterEntry[V, T]{newSample, newTime}
		f.estimates[2] = f.estimates[1]
	} else if f.comparator(newSample, f.estimates[2].sample) >= 0 {
		f.estimates[2] = filterEntry[V, T]{newSample, newTime}
	}

	if newTime-f.estimates[0].time > f.windowLength {
		f.estimates[0] = f.estimates[1]
		f.estimates[1] = f.estimates[2]
		f.estimates[2] = filterEntry[V, T]{newSample, newTime}
		if newTime-f.estimates[0].time > f.windowLength {
			f.estimates[0] = f.estimates[1]
			f.estimates[1] = f.estimates[2]
		}
		return
	}

	if f.comparator(f.estimates[1].sample, f.estimates[0].sample) == 0 &&
		newTime-f.estimates[1].time > f.windowLength/4 {
		f.estimates[2] = filterEntry[V, T]{newSample, newTime}
		f.estimates[1] = f.estimates[2]
		return
	}

	if f.comparator(f.estimates[2].sample, f.estimates[1].sample) == 0 &&
		newTime-f.estimates[2].time > f.windowLength/2 {
		f.estimates[2] = filterEntry[V, T]{newSample, newTime}
	}
}

func (f *WindowedFilter[V, T]) Reset(newSample V, newTime T) {
	e := filterEntry[V, T]{newSample, newTime}
	f.estimates[0] = e
	f.estimates[1] = e
	f.estimates[2] = e
}

func (f *WindowedFilter[V, T]) Clear() {
	var zero V
	var zeroTime T
	f.Reset(zero, zeroTime)
}
