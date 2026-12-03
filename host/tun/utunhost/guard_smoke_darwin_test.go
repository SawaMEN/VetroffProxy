//go:build darwin && !ios

package utunhost

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestPFGuardSyntax(t *testing.T) {
	if os.Getenv("VETROFF_UTUN_TEST") != "1" {
		t.Skip("requires explicit privileged PF syntax check")
	}
	device, err := Open("utun")
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	outbound := ""
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 &&
			interfaceName.MatchString(iface.Name) && !strings.HasPrefix(iface.Name, "utun") {
			outbound = iface.Name
			break
		}
	}
	if outbound == "" {
		t.Fatal("no available physical interface")
	}
	rules, err := guardRules(device.Name(), outbound, []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.222:443"),
		netip.MustParseAddrPort("[2001:db8::222]:443"),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Parse the production rules without modifying any active PF rule,
	// anchor, state or global enablement.
	if _, err := pf(context.Background(), rules, "-a", "vetroff-tun-syntax-test", "-nf", "-"); err != nil {
		t.Fatal(err)
	}
}
