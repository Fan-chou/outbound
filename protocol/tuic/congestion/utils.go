package congestion

import (
	pkgcongestion "github.com/daeuniverse/outbound/pkg/congestion"
	"github.com/daeuniverse/outbound/pkg/congestion/bbr3"
	"github.com/olicesx/quic-go"
)

func UseBBR(conn quic.Connection) {
	pkgcongestion.UseBBR(conn)
}

func UseBBR3(conn quic.Connection, opts ...bbr3.Options) {
	pkgcongestion.UseBBR3(conn, opts...)
}

func UseBrutal(conn quic.Connection, tx uint64) {
	pkgcongestion.UseBrutal(conn, tx)
}
