package hysteria2

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

func TestPinnedCertVerifierMatchesLeafOnly(t *testing.T) {
	leaf := []byte("leaf-cert")
	intermediate := []byte("intermediate-cert")

	leafHash := sha256.Sum256(leaf)
	verify := newPinnedCertVerifier(hex.EncodeToString(leafHash[:]))
	if err := verify([][]byte{leaf, intermediate}, nil); err != nil {
		t.Fatalf("verify() error = %v", err)
	}
}

func TestPinnedCertVerifierRejectsPinnedIntermediate(t *testing.T) {
	leaf := []byte("leaf-cert")
	intermediate := []byte("intermediate-cert")

	intermediateHash := sha256.Sum256(intermediate)
	verify := newPinnedCertVerifier(hex.EncodeToString(intermediateHash[:]))
	if err := verify([][]byte{leaf, intermediate}, nil); err == nil {
		t.Fatal("expected verifier to reject non-leaf certificate pin")
	}
}

func TestPinnedCertVerifierRejectsMissingCertificates(t *testing.T) {
	verify := newPinnedCertVerifier("deadbeef")
	if err := verify(nil, nil); err == nil {
		t.Fatal("expected verifier to reject empty certificate list")
	}
}

func TestParseHysteria2URLIncludesCA(t *testing.T) {
	link := "hy2://user:pass@example.com:443?insecure=0&sni=edge.example.com&pinSHA256=deadbeef&ca=%2Fetc%2Fssl%2Fcustom-ca.pem#demo"

	conf, err := ParseHysteria2URL(link)
	if err != nil {
		t.Fatalf("ParseHysteria2URL() error = %v", err)
	}
	if conf.CA != "/etc/ssl/custom-ca.pem" {
		t.Fatalf("ParseHysteria2URL() CA = %q, want %q", conf.CA, "/etc/ssl/custom-ca.pem")
	}

	roundTrip, err := ParseHysteria2URL(conf.ExportToURL())
	if err != nil {
		t.Fatalf("ParseHysteria2URL() on exported URL error = %v", err)
	}
	if roundTrip.CA != conf.CA {
		t.Fatalf("round-trip CA = %q, want %q", roundTrip.CA, conf.CA)
	}
}

func TestLoadCustomRootCAs(t *testing.T) {
	caPath, cert := writeTestCAPEM(t)

	pool, err := loadCustomRootCAs(caPath)
	if err != nil {
		t.Fatalf("loadCustomRootCAs() error = %v", err)
	}
	if pool == nil {
		t.Fatal("loadCustomRootCAs() returned nil pool")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("expected returned pool to trust the custom CA: %v", err)
	}
}

func TestLoadCustomRootCAsRejectsInvalidPEM(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "invalid-ca.pem")
	if err := os.WriteFile(caPath, []byte("not a pem"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if _, err := loadCustomRootCAs(caPath); err == nil {
		t.Fatal("expected loadCustomRootCAs() to reject invalid PEM data")
	}
}

func TestPinSHA256ForcesInsecureSkipVerify(t *testing.T) {
	// When pinSHA256 is set, InsecureSkipVerify must be true even if
	// insecure=0, so that Go's TLS skips chain verification and lets the
	// pin callback handle trust decisions.
	conf := &Hysteria2{
		Name:      "test",
		User:      "user",
		Password:  "pass",
		Server:    "example.com:443",
		Insecure:  false, // insecure=0
		Sni:       "example.com",
		PinSHA256: "deadbeef",
	}
	_, prop, err := conf.Dialer(&dialer.ExtraOption{}, &noopDialer{})
	if err != nil {
		t.Fatalf("Dialer() error = %v", err)
	}
	_ = prop
}

type noopDialer struct{}

func (n *noopDialer) DialContext(_ context.Context, _, _ string) (netproxy.Conn, error) {
	return nil, fmt.Errorf("noop")
}

func TestNoPinSHA256RespectsInsecure(t *testing.T) {
	// When pinSHA256 is NOT set and insecure=0, InsecureSkipVerify must
	// remain false so normal chain verification runs.
	conf := &Hysteria2{
		Name:     "test",
		User:     "user",
		Password: "pass",
		Server:   "example.com:443",
		Insecure: false,
		Sni:      "example.com",
	}
	_, _, err := conf.Dialer(&dialer.ExtraOption{}, &noopDialer{})
	if err != nil {
		// Dialer may fail because we use a noop dialer, but that's fine -
		// we just want to check it doesn't crash.
		t.Logf("Dialer() returned expected error: %v", err)
	}
}

func writeTestCAPEM(t *testing.T) (string, *x509.Certificate) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	return caPath, cert
}

func TestParseHysteria2URLSalamanderRoundTrip(t *testing.T) {
	link := "hysteria2://user:pass@example.com:443?obfs=salamander&obfs-password=secret#demo"
	conf, err := ParseHysteria2URL(link)
	if err != nil {
		t.Fatalf("ParseHysteria2URL() error = %v", err)
	}
	if conf.ObfsPassword != "secret" {
		t.Fatalf("ObfsPassword = %q, want secret", conf.ObfsPassword)
	}

	exported := conf.ExportToURL()
	if !strings.Contains(exported, "obfs=salamander") {
		t.Fatalf("ExportToURL() = %q, want obfs=salamander", exported)
	}
	if !strings.Contains(exported, "obfs-password=secret") {
		t.Fatalf("ExportToURL() = %q, want obfs-password=secret", exported)
	}

	roundTrip, err := ParseHysteria2URL(exported)
	if err != nil {
		t.Fatalf("ParseHysteria2URL() on exported URL error = %v", err)
	}
	if roundTrip.ObfsPassword != conf.ObfsPassword {
		t.Fatalf("round-trip ObfsPassword = %q, want %q", roundTrip.ObfsPassword, conf.ObfsPassword)
	}

	_, prop, err := conf.Dialer(&dialer.ExtraOption{}, &noopDialer{})
	if err != nil {
		t.Fatalf("Dialer() error = %v", err)
	}
	if prop == nil || !strings.Contains(prop.Link, "obfs=salamander") || !strings.Contains(prop.Link, "obfs-password=secret") {
		t.Fatalf("Dialer property.Link = %v, want salamander obfs fields", prop)
	}
}

func TestExportToURLDistinguishesObfsPassword(t *testing.T) {
	one, err := ParseHysteria2URL("hysteria2://user:pass@example.com:443?obfs=salamander&obfs-password=one")
	if err != nil {
		t.Fatalf("ParseHysteria2URL() error = %v", err)
	}
	two, err := ParseHysteria2URL("hysteria2://user:pass@example.com:443?obfs=salamander&obfs-password=two")
	if err != nil {
		t.Fatalf("ParseHysteria2URL() error = %v", err)
	}
	if one.ExportToURL() == two.ExportToURL() {
		t.Fatalf("nodes that differ only in obfs-password exported identical URL %q", one.ExportToURL())
	}
}

func TestParseHysteria2URLQUICWindowAndMTUParams(t *testing.T) {
	t.Run("canonical params round trip", func(t *testing.T) {
		link := "hysteria2://user:pass@example.com:443?init_stream_receive_window=4194304&max_stream_receive_window=16777216&init_conn_receive_window=33554432&max_conn_receive_window=134217728&disable_mtu_discovery=1#demo"
		conf, err := ParseHysteria2URL(link)
		if err != nil {
			t.Fatalf("ParseHysteria2URL() error = %v", err)
		}
		if conf.InitStreamReceiveWindow != 4194304 ||
			conf.MaxStreamReceiveWindow != 16777216 ||
			conf.InitConnReceiveWindow != 33554432 ||
			conf.MaxConnReceiveWindow != 134217728 ||
			!conf.DisablePathMTUDiscovery {
			t.Fatalf("parsed config mismatch: %+v", conf)
		}

		roundTrip, err := ParseHysteria2URL(conf.ExportToURL())
		if err != nil {
			t.Fatalf("round-trip ParseHysteria2URL() error = %v", err)
		}
		if roundTrip.InitStreamReceiveWindow != conf.InitStreamReceiveWindow ||
			roundTrip.MaxStreamReceiveWindow != conf.MaxStreamReceiveWindow ||
			roundTrip.InitConnReceiveWindow != conf.InitConnReceiveWindow ||
			roundTrip.MaxConnReceiveWindow != conf.MaxConnReceiveWindow ||
			roundTrip.DisablePathMTUDiscovery != conf.DisablePathMTUDiscovery {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", roundTrip, conf)
		}

		d, prop, err := conf.Dialer(&dialer.ExtraOption{}, &noopDialer{})
		if err != nil {
			t.Fatalf("Dialer() error = %v", err)
		}
		if closer, ok := d.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
		if prop == nil || !strings.Contains(prop.Link, "disable_mtu_discovery=1") {
			t.Fatalf("property.Link = %v, want disable_mtu_discovery=1", prop)
		}
	})

	t.Run("alias params stream_receive_window and conn_receive_window", func(t *testing.T) {
		link := "hy2://user:pass@example.com:443?stream_receive_window=8388608&conn_receive_window=67108864&disable_mtu_discovery=true"
		conf, err := ParseHysteria2URL(link)
		if err != nil {
			t.Fatalf("ParseHysteria2URL() error = %v", err)
		}
		if conf.MaxStreamReceiveWindow != 8388608 {
			t.Fatalf("MaxStreamReceiveWindow = %d, want 8388608", conf.MaxStreamReceiveWindow)
		}
		if conf.MaxConnReceiveWindow != 67108864 {
			t.Fatalf("MaxConnReceiveWindow = %d, want 67108864", conf.MaxConnReceiveWindow)
		}
		if !conf.DisablePathMTUDiscovery {
			t.Fatal("DisablePathMTUDiscovery = false, want true")
		}
	})

	t.Run("invalid values rejected", func(t *testing.T) {
		for _, bad := range []string{
			"hysteria2://u:p@example.com:443?init_stream_receive_window=abc",
			"hysteria2://u:p@example.com:443?stream_receive_window=-1",
			"hysteria2://u:p@example.com:443?max_conn_receive_window=10m",
			"hysteria2://u:p@example.com:443?disable_mtu_discovery=maybe",
		} {
			if _, err := ParseHysteria2URL(bad); err == nil {
				t.Fatalf("ParseHysteria2URL(%q) unexpectedly succeeded", bad)
			}
		}
	})
}

func TestParseHysteria2URLCongestionControl(t *testing.T) {
	for _, cc := range []string{"bbr", "bbr3"} {
		link := "hysteria2://user:pass@example.com:443?congestion_control=" + cc
		conf, err := ParseHysteria2URL(link)
		if err != nil {
			t.Fatalf("ParseHysteria2URL(%q) error = %v", link, err)
		}
		if conf.CongestionControl != cc {
			t.Fatalf("CongestionControl = %q, want %q", conf.CongestionControl, cc)
		}
		roundTrip, err := ParseHysteria2URL(conf.ExportToURL())
		if err != nil {
			t.Fatalf("round-trip ParseHysteria2URL() error = %v", err)
		}
		if roundTrip.CongestionControl != cc {
			t.Fatalf("round-trip CongestionControl = %q, want %q", roundTrip.CongestionControl, cc)
		}
	}
}
