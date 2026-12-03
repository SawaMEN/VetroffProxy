//go:build darwin && !ios

package utunhost

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestGuardRules(t *testing.T) {
	rules, err := guardRules("utun9", "en0", []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("[2001:db8::1]:8443")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"on utun9", "on lo0", "to 192.0.2.1 port 443 user root", "to 2001:db8::1 port 8443 user root", "block drop out quick all"} {
		if !strings.Contains(rules, want) {
			t.Fatal(rules)
		}
	}
	if _, err := guardRules("utun9", "en0;bad", []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}); err == nil {
		t.Fatal("accepted malformed interface")
	}
}

func TestGuardRequiresEmptyHookAndCleansOnlyAnchor(t *testing.T) {
	var calls []string
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		key := strings.Join(args, " ")
		calls = append(calls, key)
		switch key {
		case "-s info":
			return "Status: Enabled", nil
		case "-sr":
			return "anchor \"vetroff-tun\" all", nil
		default:
			return "", nil
		}
	}
	cleanup, err := installGuard(context.Background(), "block drop out quick all\n", run)
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil || len(calls) != 6 || calls[5] != "-a vetroff-tun -F rules" {
		t.Fatal(calls, err)
	}
}
