package direct

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func reserveFreePort(t *testing.T, network string) int {
	t.Helper()
	if network == "tcp" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp: %v", err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return port
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func TestLocalDialHintMaskingAndValidity(t *testing.T) {
	ctx := WithLocalDialHint(context.Background(), LocalDialHint{
		LocalAddrPort: netip.MustParseAddrPort("[::ffff:127.0.0.1]:23456"),
		IPv6FlowLabel: 0xfff12345,
	})
	hint, ok := LocalDialHintFromContext(ctx)
	if !ok {
		t.Fatal("expected hint to be present")
	}
	if got := hint.LocalAddrPort.String(); got != "127.0.0.1:23456" {
		t.Fatalf("LocalAddrPort = %q, want 127.0.0.1:23456", got)
	}
	if hint.IPv6FlowLabel != 0x12345 {
		t.Fatalf("IPv6FlowLabel = 0x%x, want 0x12345", hint.IPv6FlowLabel)
	}

	empty := WithLocalDialHint(context.Background(), LocalDialHint{})
	if _, ok := LocalDialHintFromContext(empty); ok {
		t.Fatal("expected empty hint to be ignored")
	}
}

func TestDialTCPWithLocalAddrPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	port := reserveFreePort(t, "tcp")
	accepted := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- conn.RemoteAddr().String()
		_ = conn.Close()
	}()

	d := NewDirectDialerLaddr(netip.Addr{}, Option{})
	ctx := WithLocalDialHint(context.Background(), LocalDialHint{
		LocalAddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)),
		IPv6FlowLabel: 0x1a2b3, // ignored on IPv4 / non-Linux without failing dial
	})
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext tcp: %v", err)
	}
	defer func() { _ = conn.Close() }()

	select {
	case remote := <-accepted:
		ap, err := netip.ParseAddrPort(remote)
		if err != nil {
			t.Fatalf("parse remote addr %q: %v", remote, err)
		}
		if int(ap.Port()) != port {
			t.Fatalf("observed remote port = %d, want %d", ap.Port(), port)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for accept")
	}
}

func TestDialUDPWithLocalAddrPort(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer func() { _ = srv.Close() }()

	port := reserveFreePort(t, "udp")
	d := NewDirectDialerLaddr(netip.Addr{}, Option{})
	ctx := WithLocalDialHint(context.Background(), LocalDialHint{
		LocalAddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)),
		IPv6FlowLabel: 0x54321, // ignored on IPv4 / non-Linux without failing dial
	})
	conn, err := d.DialContext(ctx, "udp", srv.LocalAddr().String())
	if err != nil {
		t.Fatalf("DialContext udp: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	_, from, err := srv.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP: %v", err)
	}
	if from.Port != port {
		t.Fatalf("observed UDP source port = %d, want %d", from.Port, port)
	}
}
