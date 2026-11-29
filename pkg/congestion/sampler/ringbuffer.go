package sampler

// RingBuffer is a growable circular queue without per-element heap allocations.
type RingBuffer[T any] struct {
	ring             []T
	headPos, tailPos int
	full             bool
}

func (r *RingBuffer[T]) Init(size int) {
	r.ring = make([]T, size)
}

func (r *RingBuffer[T]) Len() int {
	if r.full {
		return len(r.ring)
	}
	if r.tailPos >= r.headPos {
		return r.tailPos - r.headPos
	}
	return r.tailPos - r.headPos + len(r.ring)
}

func (r *RingBuffer[T]) Empty() bool {
	return !r.full && r.headPos == r.tailPos
}

func (r *RingBuffer[T]) PushBack(t T) {
	if r.full || len(r.ring) == 0 {
		r.grow()
	}
	r.ring[r.tailPos] = t
	r.tailPos++
	if r.tailPos == len(r.ring) {
		r.tailPos = 0
	}
	if r.tailPos == r.headPos {
		r.full = true
	}
}

func (r *RingBuffer[T]) PopFront() T {
	if r.Empty() {
		panic("sampler: pop from an empty ring buffer")
	}
	r.full = false
	t := r.ring[r.headPos]
	r.ring[r.headPos] = *new(T)
	r.headPos++
	if r.headPos == len(r.ring) {
		r.headPos = 0
	}
	return t
}

func (r *RingBuffer[T]) Offset(index int) *T {
	if r.Empty() || index < 0 || index >= r.Len() {
		panic("sampler: invalid ring buffer offset")
	}
	offset := (r.headPos + index) % len(r.ring)
	return &r.ring[offset]
}

func (r *RingBuffer[T]) Front() *T {
	if r.Empty() {
		panic("sampler: front from an empty ring buffer")
	}
	return &r.ring[r.headPos]
}

func (r *RingBuffer[T]) Back() *T {
	if r.Empty() {
		panic("sampler: back from an empty ring buffer")
	}
	return r.Offset(r.Len() - 1)
}

func (r *RingBuffer[T]) grow() {
	oldRing := r.ring
	newSize := len(oldRing) * 2
	if newSize == 0 {
		newSize = 1
	}
	r.ring = make([]T, newSize)
	headLen := copy(r.ring, oldRing[r.headPos:])
	copy(r.ring[headLen:], oldRing[:r.headPos])
	r.headPos, r.tailPos, r.full = 0, len(oldRing), false
}

func (r *RingBuffer[T]) Clear() {
	clear(r.ring)
	r.headPos, r.tailPos, r.full = 0, 0, false
}
