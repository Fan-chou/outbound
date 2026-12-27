package vision

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"github.com/daeuniverse/outbound/pool"
)

func poisonPoolBucket(size int) {
	b := pool.Get(size)
	b = b[:cap(b)]
	for i := range b {
		b[i] = 0xAA
	}
	pool.Put(b)
}

func TestApplyPaddingFromPoolFillsPooledSuffix(t *testing.T) {
	// longPadding for "hi" yields paddingLen in [898,1397], which hits
	// pool buckets 1024 and 2048 — poison both, not a smaller unused bucket.
	poisonPoolBucket(1000)
	poisonPoolBucket(1100)

	userUUID := make([]byte, 16)
	payload := []byte("hi")
	frame := ApplyPaddingFromPool(payload, commandPaddingContinue, userUUID, true)
	defer pool.Put(frame)
	suffix := frame[PaddingHeaderLen+len(payload):]
	if len(suffix) < 16 {
		t.Fatalf("suffix too short to judge fill: %d", len(suffix))
	}
	aa := 0
	for _, b := range suffix {
		if b == 0xAA {
			aa++
		}
	}
	if aa == len(suffix) {
		t.Fatal("suffix is unfilled pool memory")
	}
}

func TestWritePaddingSplitsPayloadsOverUint16(t *testing.T) {
	userUUID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	for _, size := range []int{math.MaxUint16, math.MaxUint16 + 1, 150000} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i*31 + 7)
		}
		var wire bytes.Buffer
		if err := writePadding(&wire, payload, commandPaddingEnd, userUUID, false); err != nil {
			t.Fatalf("size=%d writePadding: %v", size, err)
		}

		data := wire.Bytes()
		pos := 0
		var decoded []byte
		frames := 0
		for pos < len(data) {
			if frames == 0 {
				if !bytes.Equal(data[pos:pos+len(userUUID)], userUUID) {
					t.Fatalf("size=%d missing UUID on first frame", size)
				}
				pos += len(userUUID)
			}
			cmd := data[pos]
			pos++
			contentLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			pos += 2
			paddingLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			pos += 2
			decoded = append(decoded, data[pos:pos+contentLen]...)
			pos += contentLen + paddingLen
			frames++
			if pos < len(data) && cmd != commandPaddingContinue {
				t.Fatalf("size=%d intermediate frame cmd=%d, want continue", size, cmd)
			}
			if pos == len(data) && cmd != commandPaddingEnd {
				t.Fatalf("size=%d final frame cmd=%d, want end", size, cmd)
			}
		}
		if !bytes.Equal(decoded, payload) {
			t.Fatalf("size=%d round-trip payload mismatch (got %d bytes)", size, len(decoded))
		}
	}
}

func BenchmarkWritePaddingSmall(b *testing.B) {
	payload := make([]byte, 1200)
	userUUID := make([]byte, 16)
	var sink bytes.Buffer
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sink.Reset()
		if err := writePadding(&sink, payload, commandPaddingContinue, userUUID, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWritePaddingLargeSplit(b *testing.B) {
	payload := make([]byte, 150000)
	userUUID := make([]byte, 16)
	var sink bytes.Buffer
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sink.Reset()
		if err := writePadding(&sink, payload, commandPaddingEnd, userUUID, false); err != nil {
			b.Fatal(err)
		}
	}
}
