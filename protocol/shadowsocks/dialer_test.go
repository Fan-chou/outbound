package shadowsocks

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

type streamOnlyConn struct {
	closed bool
}

func (c *streamOnlyConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *streamOnlyConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *streamOnlyConn) Close() error                     { c.closed = true; return nil }
func (c *streamOnlyConn) SetDeadline(time.Time) error      { return nil }
func (c *streamOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (c *streamOnlyConn) SetWriteDeadline(time.Time) error { return nil }

type streamOnlyDialer struct{ conn *streamOnlyConn }

func (d streamOnlyDialer) DialContext(context.Context, string, string) (netproxy.Conn, error) {
	return d.conn, nil
}

func TestShadowsocksUDPRejectsNonPacketConn(t *testing.T) {
	underlay := &streamOnlyConn{}
	d, err := NewDialer(streamOnlyDialer{conn: underlay}, protocol.Header{
		Cipher:       "aes-128-gcm",
		Password:     "pass",
		ProxyAddress: "127.0.0.1:8388",
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "udp", "1.1.1.1:53")
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected error for non-PacketConn underlay")
	}
	if !underlay.closed {
		t.Fatal("expected non-PacketConn underlay to be closed")
	}
}
