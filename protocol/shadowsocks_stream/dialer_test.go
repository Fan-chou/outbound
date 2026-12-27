package shadowsocks_stream

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
)

type Params struct {
	Method, Passwd, Address, Port string
}

func requireShadowsocksStreamIntegration(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping shadowsocks_stream integration test in short mode")
	}
	if os.Getenv("OUTBOUND_INTEGRATION") == "" {
		t.Skip("skipping shadowsocks_stream integration test; set OUTBOUND_INTEGRATION=1 to enable")
	}
}

func TestNewSSStream(t *testing.T) {
	requireShadowsocksStreamIntegration(t)
	// https://github.com/winterssy/SSR-Docker

	params := Params{
		Method:  "aes-256-cfb",
		Passwd:  "p@ssw0rd",
		Address: "localhost",
		Port:    "8989",
	}
	dialer, err := NewDialer(direct.SymmetricDirect, protocol.Header{
		Cipher:       params.Method,
		Password:     params.Passwd,
		ProxyAddress: net.JoinHostPort(params.Address, params.Port),
	})
	if err != nil {
		t.Fatal(err)
	}
	c := http.Client{
		Transport: &http.Transport{Dial: func(network string, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(context.Background(), "tcp", addr)
			if err != nil {
				return nil, err
			}
			return &netproxy.FakeNetConn{
				Conn:  c,
				LAddr: nil,
				RAddr: nil,
			}, nil
		}},
	}
	resp, err := c.Get("https://www.baidu.com")
	if err != nil {
		t.Fatal(err)
	}
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(resp.Body)
	defer func() { _ = resp.Body.Close() }()
	t.Log(buf.String())
}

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

func TestShadowsocksStreamUDPRejectsNonPacketConn(t *testing.T) {
	underlay := &streamOnlyConn{}
	d, err := NewDialer(streamOnlyDialer{conn: underlay}, protocol.Header{
		Cipher:       "aes-256-cfb",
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
