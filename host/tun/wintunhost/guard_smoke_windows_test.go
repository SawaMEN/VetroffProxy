package wintunhost

import (
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Register the exact production condition types in a real dynamic WFP
// session, narrowed to documentation-only destinations. Never install
// a host-wide block on a CI runner.
func TestWFPNarrowRegistration(t *testing.T) {
	if os.Getenv("VETROFF_WFP_TEST") != "1" {
		t.Skip("requires explicit elevated WFP test")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var luid uint64
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		luid, err = interfaceLUID(iface.Name)
		if err == nil && luid != 0 {
			break
		}
	}
	if luid == 0 {
		t.Fatal("no available interface LUID")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	app, err := wf.AppID(exe)
	if err != nil {
		t.Fatal(err)
	}
	session, err := wf.New(&wf.Options{Name: "VetrOFF narrow test", Dynamic: true})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	layer := wf.SublayerID(guid)
	if err := session.AddSublayer(&wf.Sublayer{ID: layer, Name: "VetrOFF narrow test"}); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddrPort("192.0.2.222:443")
	b := netip.MustParseAddrPort("[2001:db8::222]:443")
	rules := guardRules(luid, luid, app, []netip.AddrPort{a, b})
	for _, rule := range rules {
		id, err := windows.GenerateGUID()
		if err != nil {
			t.Fatal(err)
		}
		rule.ID, rule.Sublayer = wf.RuleID(id), layer
		if rule.Name != "VetrOFF pinned TCP carrier" {
			addr := a.Addr()
			if rule.Layer == wf.LayerALEAuthConnectV6 {
				addr = b.Addr()
			}
			rule.Conditions = append(rule.Conditions, &wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: addr})
		}
		if err := session.AddRule(rule); err != nil {
			t.Fatalf("register %s: %v", rule.Name, err)
		}
	}
	observed, err := session.Rules()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, rule := range observed {
		if rule.Sublayer == layer {
			count++
		}
	}
	if count != len(rules) {
		t.Fatalf("registered %d rules, expected %d", count, len(rules))
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	observer, err := wf.New(&wf.Options{Name: "VetrOFF narrow test observer", Dynamic: true})
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	layers, err := observer.Sublayers()
	if err != nil {
		t.Fatal(err)
	}
	for _, existing := range layers {
		if existing.ID == layer {
			t.Fatal("dynamic sublayer survived session close")
		}
	}
}
