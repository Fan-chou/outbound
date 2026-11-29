package congestion

import (
	"testing"

	"github.com/daeuniverse/outbound/pkg/congestion/bbr3"
	"github.com/daeuniverse/outbound/pkg/congestion/brutal"
)

func TestNormalizeAlgorithmAndControllerSelection(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", AlgorithmBBR3},
		{"  ", AlgorithmBBR3},
		{"unknown", AlgorithmBBR3},
		{"bbr3", AlgorithmBBR3},
		{"BBRv3", AlgorithmBBR3},
		{"bbr", AlgorithmBBR},
		{"BBR1", AlgorithmBBR},
		{"bbrv1", AlgorithmBBR},
		{"brutal", AlgorithmBrutal},
	} {
		if got := NormalizeAlgorithm(tc.in); got != tc.want {
			t.Fatalf("NormalizeAlgorithm(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Default (unset) constructs BBRv3.
	if _, ok := NewController("", 0, 1200).(*bbr3.Sender); !ok {
		t.Fatalf("default controller is %T, want *bbr3.Sender", NewController("", 0, 1200))
	}
	// Brutal with cwnd==0 falls back to BBRv3.
	if _, ok := NewController("brutal", 0, 1200).(*bbr3.Sender); !ok {
		t.Fatalf("brutal(cwnd=0) controller is %T, want *bbr3.Sender", NewController("brutal", 0, 1200))
	}
	// Brutal with positive cwnd constructs BrutalSender.
	if _, ok := NewController("brutal", 10_000_000, 1200).(*brutal.BrutalSender); !ok {
		t.Fatalf("brutal(cwnd>0) controller is %T, want *brutal.BrutalSender", NewController("brutal", 10_000_000, 1200))
	}
	// Explicit "bbr" selects BBRv1 (not *bbr3.Sender).
	bbr1 := NewController("bbr", 0, 1200)
	if _, isV3 := bbr1.(*bbr3.Sender); isV3 {
		t.Fatal("explicit bbr unexpectedly returned *bbr3.Sender")
	}
	if state, ok := bbr1.(interface{ DatagramSendState() map[string]any }); !ok || state.DatagramSendState()["algorithm"] != "bbr" {
		t.Fatalf("explicit bbr DatagramSendState mismatch: %T", bbr1)
	}
}
