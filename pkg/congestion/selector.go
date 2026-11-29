package congestion

import (
	"net"
	"strings"

	"github.com/daeuniverse/outbound/pkg/congestion/bbr"
	"github.com/daeuniverse/outbound/pkg/congestion/bbr3"
	"github.com/daeuniverse/outbound/pkg/congestion/brutal"
	"github.com/daeuniverse/outbound/pkg/congestion/sampler"
	"github.com/olicesx/quic-go"
	quiccongestion "github.com/olicesx/quic-go/congestion"
)

// Algorithm names recognized in protocol configuration and proxy links.
const (
	AlgorithmBBR    = "bbr"
	AlgorithmBBR3   = "bbr3"
	AlgorithmBrutal = "brutal"
)

// NormalizeAlgorithm canonicalizes a configured congestion control identifier.
// Empty or unrecognized values default to BBRv3; explicit "bbr"/"bbr1"/"bbrv1"
// selects BBRv1 for high-random-loss links.
func NormalizeAlgorithm(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bbr", "bbr1", "bbrv1":
		return AlgorithmBBR
	case "bbr3", "bbrv3":
		return AlgorithmBBR3
	case "brutal":
		return AlgorithmBrutal
	default:
		return AlgorithmBBR3
	}
}

// NewFactory returns a quic.Config.CongestionControlFactory for the given
// algorithm and optional brutal target bandwidth (bytes/s).
func NewFactory(algorithm string, cwnd uint64) func(quiccongestion.ByteCount) quiccongestion.CongestionControl {
	normalized := NormalizeAlgorithm(algorithm)
	return func(initialMaxDatagramSize quiccongestion.ByteCount) quiccongestion.CongestionControl {
		return NewController(normalized, cwnd, initialMaxDatagramSize)
	}
}

// NewController constructs a congestion controller for the requested algorithm.
func NewController(algorithm string, cwnd uint64, initialMaxDatagramSize quiccongestion.ByteCount) quiccongestion.CongestionControl {
	switch NormalizeAlgorithm(algorithm) {
	case AlgorithmBrutal:
		if cwnd > 0 {
			bs := brutal.NewBrutalSender(cwnd)
			if initialMaxDatagramSize > 0 {
				bs.SetMaxDatagramSize(initialMaxDatagramSize)
			}
			return bs
		}
		return bbr3.NewSender(sampler.DefaultClock{}, initialMaxDatagramSize)
	case AlgorithmBBR:
		return bbr.NewBbrSender(sampler.DefaultClock{}, initialMaxDatagramSize)
	default:
		return bbr3.NewSender(sampler.DefaultClock{}, initialMaxDatagramSize)
	}
}

// UseBBR installs BBRv1 on an existing QUIC connection.
func UseBBR(conn quic.Connection) {
	conn.SetCongestionControl(bbr.NewBbrSender(
		sampler.DefaultClock{},
		InitialPacketSize(conn.RemoteAddr()),
	))
}

// UseBBR3 installs BBRv3 on an existing QUIC connection.
func UseBBR3(conn quic.Connection, opts ...bbr3.Options) {
	conn.SetCongestionControl(bbr3.NewSender(
		sampler.DefaultClock{},
		InitialPacketSize(conn.RemoteAddr()),
		opts...,
	))
}

// UseBrutal installs Brutal with target bandwidth tx (bytes/s).
func UseBrutal(conn quic.Connection, tx uint64) {
	conn.SetCongestionControl(brutal.NewBrutalSender(tx))
}

// SetCongestionController installs the configured controller on conn.
func SetCongestionController(conn quic.Connection, algorithm string, cwnd uint64) {
	conn.SetCongestionControl(NewController(algorithm, cwnd, InitialPacketSize(conn.RemoteAddr())))
}

// InitialPacketSize returns the conservative initial QUIC datagram size for addr.
func InitialPacketSize(addr net.Addr) quiccongestion.ByteCount {
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		if udpAddr.IP.To4() != nil {
			return quiccongestion.InitialPacketSizeIPv4
		}
		return quiccongestion.InitialPacketSizeIPv6
	}
	return quiccongestion.MinInitialPacketSize
}
