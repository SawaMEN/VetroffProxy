package wintunhost

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
)

func TestDNSResetOnFailure(t *testing.T) {
	dns, err := routing.ValidateSystemDNS(true, true, "9.9.9.9", "2620:fe::fe")
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	run := func(_ context.Context, script string) error {
		calls = append(calls, script)
		if strings.Contains(script, "-ServerAddresses @") {
			return errors.New("partial failure")
		}
		return nil
	}
	if _, err := configureDNS(context.Background(), 42, dns, run); err == nil {
		t.Fatal("expected failure")
	}
	if len(calls) != 3 || !strings.Contains(calls[0], "Find-NetRoute") ||
		!strings.Contains(calls[1], "-InterfaceIndex 42 -ServerAddresses") ||
		!strings.Contains(calls[2], "-InterfaceIndex 42 -ResetServerAddresses") {
		t.Fatal(calls)
	}
}
