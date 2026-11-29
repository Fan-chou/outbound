package sampler

import "github.com/olicesx/quic-go/congestion"

type entryWrapper[T any] struct {
	present bool
	entry   T
}

// PacketNumberIndexedQueue stores per-packet state indexed by monotonic packet number.
type PacketNumberIndexedQueue[T any] struct {
	entries                RingBuffer[entryWrapper[T]]
	numberOfPresentEntries int
	firstPacket            congestion.PacketNumber
}

func NewPacketNumberIndexedQueue[T any](size int) *PacketNumberIndexedQueue[T] {
	q := &PacketNumberIndexedQueue[T]{
		firstPacket: congestion.InvalidPacketNumber,
	}
	q.entries.Init(size)
	return q
}

func (p *PacketNumberIndexedQueue[T]) Emplace(packetNumber congestion.PacketNumber, entry T) bool {
	if packetNumber == congestion.InvalidPacketNumber {
		return false
	}
	if p.IsEmpty() {
		p.entries.PushBack(entryWrapper[T]{
			present: true,
			entry:   entry,
		})
		p.numberOfPresentEntries = 1
		p.firstPacket = packetNumber
		return true
	}
	if packetNumber <= p.LastPacket() {
		return false
	}
	offset := int(packetNumber - p.FirstPacket())
	if gap := offset - p.entries.Len(); gap > 0 {
		for i := 0; i < gap; i++ {
			p.entries.PushBack(entryWrapper[T]{})
		}
	}
	p.entries.PushBack(entryWrapper[T]{
		present: true,
		entry:   entry,
	})
	p.numberOfPresentEntries++
	return true
}

func (p *PacketNumberIndexedQueue[T]) GetEntry(packetNumber congestion.PacketNumber) *T {
	ew := p.getEntryWrapper(packetNumber)
	if ew == nil {
		return nil
	}
	return &ew.entry
}

func (p *PacketNumberIndexedQueue[T]) Remove(packetNumber congestion.PacketNumber, f func(T)) bool {
	ew := p.getEntryWrapper(packetNumber)
	if ew == nil {
		return false
	}
	if f != nil {
		f(ew.entry)
	}
	ew.present = false
	p.numberOfPresentEntries--
	if packetNumber == p.FirstPacket() {
		p.cleanup()
	}
	return true
}

func (p *PacketNumberIndexedQueue[T]) RemoveUpTo(packetNumber congestion.PacketNumber) {
	if packetNumber == congestion.InvalidPacketNumber {
		p.Clear()
		return
	}
	for !p.entries.Empty() &&
		p.firstPacket != congestion.InvalidPacketNumber &&
		p.firstPacket < packetNumber {
		if p.entries.Front().present {
			p.numberOfPresentEntries--
		}
		p.entries.PopFront()
		p.firstPacket++
	}
	p.cleanup()
}

func (p *PacketNumberIndexedQueue[T]) Clear() {
	p.entries.Clear()
	p.numberOfPresentEntries = 0
	p.firstPacket = congestion.InvalidPacketNumber
}

func (p *PacketNumberIndexedQueue[T]) IsEmpty() bool {
	return p.numberOfPresentEntries == 0
}

func (p *PacketNumberIndexedQueue[T]) NumberOfPresentEntries() int {
	return p.numberOfPresentEntries
}

func (p *PacketNumberIndexedQueue[T]) FirstPacket() congestion.PacketNumber {
	return p.firstPacket
}

func (p *PacketNumberIndexedQueue[T]) LastPacket() congestion.PacketNumber {
	if p.IsEmpty() {
		return congestion.InvalidPacketNumber
	}
	return p.firstPacket + congestion.PacketNumber(p.entries.Len()-1)
}

func (p *PacketNumberIndexedQueue[T]) cleanup() {
	for !p.entries.Empty() && !p.entries.Front().present {
		p.entries.PopFront()
		p.firstPacket++
	}
	if p.entries.Empty() {
		p.firstPacket = congestion.InvalidPacketNumber
	}
}

func (p *PacketNumberIndexedQueue[T]) getEntryWrapper(packetNumber congestion.PacketNumber) *entryWrapper[T] {
	if packetNumber == congestion.InvalidPacketNumber ||
		p.IsEmpty() ||
		packetNumber < p.firstPacket {
		return nil
	}
	offset := int(packetNumber - p.firstPacket)
	if offset >= p.entries.Len() {
		return nil
	}
	ew := p.entries.Offset(offset)
	if ew == nil || !ew.present {
		return nil
	}
	return ew
}
