//go:build !mozilla

package androidsdk

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"golang.org/x/net/proxy"
)

func TestVATProtectedSession(t *testing.T) {
	link, err := vetroff.ClientConfigToLink(vetroff.ClientConfig{ServerURL: "https://127.0.0.1:443", Transport: "vat", TLSBackend: "go", Credentials: vetroff.Credentials{Username: "alice", Password: "private-pass"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateLink(link); err != nil {
		t.Fatal(err)
	}
	protection := new(denySocket)
	s, err := NewProtectedSession(link, protection)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	port, err := s.StartSOCKS()
	if err != nil {
		t.Fatal(err)
	}
	d, err := proxy.SOCKS5("tcp", "127.0.0.1:"+strconv.Itoa(port), nil, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial("tcp", "example.invalid:443")
	if conn != nil {
		conn.Close()
	}
	if err == nil || protection.calls.Load() != 1 {
		t.Fatalf("socket owner: %v, calls=%d", err, protection.calls.Load())
	}
	if err := s.NotifyNetworkChange(); err != nil {
		t.Fatal(err)
	}
	status := s.StatusJSON()
	if !strings.Contains(status, `"transport":"vat"`) || strings.Contains(status, "private-pass") || strings.Contains(status, "127.0.0.1") {
		t.Fatal("unexpected VAT status")
	}
}

func TestVATAndroidStaticUDP(t *testing.T) {
	cfg := vetroff.ClientConfig{ServerURL: "https://127.0.0.1:443", Transport: "vat", TLSBackend: "go", EnableUDP: true, Credentials: vetroff.Credentials{Username: "alice", Password: "private-pass"}}
	link, err := vetroff.ClientConfigToLink(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewProtectedSession(link, new(denySocket))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if !strings.Contains(s.StatusJSON(), `"vat_udp":true`) || !strings.Contains(ModuleInfoJSON(), `"vat-udp":"experimental"`) {
		t.Fatal("missing VAT UDP capabilities")
	}
	if n, err := MaxUDPPayload("[::1]:53"); err != nil || n != 1210 {
		t.Fatal("invalid budget", n, err)
	}
}
