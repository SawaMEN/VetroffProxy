package wintunhost

import (
	"net/netip"
	"testing"

	"github.com/tailscale/wf"
)

func TestGuardRules(t *testing.T) {
	rules := guardRules(123, 456, "app", []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")})
	if len(rules) != 7 {
		t.Fatal(len(rules))
	}
	for i, rule := range rules {
		if rule.HardAction || rule.Persistent || rule.BootTime {
			t.Fatal("unexpected persistent or hard rule")
		}
		if i >= len(rules)-2 {
			if rule.Action != wf.ActionBlock || len(rule.Conditions) != 0 {
				t.Fatal("missing default deny")
			}
		} else if rule.Action != wf.ActionPermit || len(rule.Conditions) == 0 {
			t.Fatal("unrestricted permit")
		}
		if rule.Name == "VetrOFF pinned TCP carrier" && (len(rule.Conditions) != 5 || rule.Layer != wf.LayerALEAuthConnectV4) {
			t.Fatal("incomplete carrier restriction")
		}
	}
}
