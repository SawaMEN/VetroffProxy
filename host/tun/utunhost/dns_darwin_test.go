//go:build darwin && !ios

package utunhost

import (
	"context"
	"strings"
	"testing"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
)

func TestDNSServiceMapping(t *testing.T) {
	order := "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n(2) Ethernet\n(Hardware Port: Ethernet, Device: en1)\n(*) Disabled Wi-Fi\n(Hardware Port: Disabled Wi-Fi, Device: en2)"
	if !serviceMatches(order, "Wi-Fi", "en0") || serviceMatches(order, "Wi-Fi", "en1") || serviceMatches(order, "-help", "en0") {
		t.Fatal("invalid mapping")
	}
	if serviceMatches(order, "Disabled Wi-Fi", "en2") || serviceMatches(order, "* Disabled Wi-Fi", "en2") {
		t.Fatal("disabled service accepted")
	}
	if _, err := parseDNS("unexpected output", "Wi-Fi"); err == nil {
		t.Fatal("accepted unrecognized DNS snapshot")
	}
}

func TestDNSRestoresAutomaticMode(t *testing.T) {
	dns, err := routing.ValidateSystemDNS(true, true, "9.9.9.9", "2620:fe::fe")
	if err != nil {
		t.Fatal(err)
	}
	current := "There aren't any DNS Servers set on Wi-Fi."
	var sets []string
	run := func(_ context.Context, path string, args ...string) (string, error) {
		if path == "/sbin/route" {
			return "interface: utun99", nil
		}
		switch args[0] {
		case "-listnetworkserviceorder":
			return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)", nil
		case "-getdnsservers":
			return current, nil
		case "-setdnsservers":
			sets = append(sets, strings.Join(args[2:], " "))
			if args[2] == "Empty" {
				current = "There aren't any DNS Servers set on Wi-Fi."
			} else {
				current = strings.Join(args[2:], "\n")
			}
			return "", nil
		default:
			t.Fatal(args)
			return "", nil
		}
	}
	cleanup, err := configureDNS(context.Background(), "utun99", "en0", "Wi-Fi", dns, run)
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if len(sets) != 2 || sets[0] != "9.9.9.9 2620:fe::fe" || sets[1] != "Empty" {
		t.Fatal(sets)
	}
}
