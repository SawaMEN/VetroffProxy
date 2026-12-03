package routing

import (
	"net/netip"
	"testing"
)

func TestGuardEndpoints(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.1:443")
	b := netip.MustParseAddrPort("[2001:db8::1]:8443")
	got, err := GuardEndpoints([]netip.AddrPort{b, a, a})
	if err != nil || len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatal(got, err)
	}
	for _, invalid := range [][]netip.AddrPort{nil, {netip.MustParseAddrPort("127.0.0.1:443")}, {netip.MustParseAddrPort("192.0.2.1:0")}} {
		if _, err := GuardEndpoints(invalid); err == nil {
			t.Fatal("accepted invalid endpoint")
		}
	}
}
