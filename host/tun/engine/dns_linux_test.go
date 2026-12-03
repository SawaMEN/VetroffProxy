//go:build linux

package engine

import (
	"net/netip"
	"testing"
)

func TestDNSPolicy(t *testing.T) {
	p, err := ParseDNS("9.9.9.9", "2620:fe::fe")
	if err != nil {
		t.Fatal(err)
	}
	for original, expected := range map[string]string{
		"8.8.8.8:53":         "9.9.9.9:53",
		"[2001:4860::1]:53":  "[2620:fe::fe]:53",
		"8.8.8.8:443":        "8.8.8.8:443",
		"[2001:4860::1]:853": "[2001:4860::1]:853",
	} {
		got := p.target(netip.MustParseAddrPort(original))
		if got.String() != expected {
			t.Errorf("%s: got %s, want %s", original, got, expected)
		}
	}
}

func TestDNSValidation(t *testing.T) {
	for _, value := range []string{"example.org", "127.0.0.1", "0.0.0.0", "224.0.0.1", "192.168.1.1", "::ffff:9.9.9.9", "2620:fe::fe"} {
		if _, err := ParseDNS(value, ""); err == nil {
			t.Errorf("accepted IPv4 resolver %q", value)
		}
	}
	for _, value := range []string{"::1", "fe80::1%eth0", "fc00::1", "ff02::1", "9.9.9.9"} {
		if _, err := ParseDNS("", value); err == nil {
			t.Errorf("accepted IPv6 resolver %q", value)
		}
	}
	p, err := ParseDNS("", "")
	dst := netip.MustParseAddrPort("9.9.9.9:53")
	if err != nil || p.target(dst) != dst {
		t.Fatal("default DNS policy must be transparent")
	}
}
