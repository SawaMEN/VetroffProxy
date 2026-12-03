package wintunhost

import (
	"context"
	"strings"
	"testing"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
)

func TestRouteOperations(t *testing.T) {
	var plan routing.Plan
	for _, prefix := range []string{"192.0.2.0/24", "2001:db8::/32"} {
		if err := plan.Set(prefix); err != nil {
			t.Fatal(err)
		}
	}
	var scripts []string
	run := func(_ context.Context, script string) error {
		scripts = append(scripts, script)
		return nil
	}
	cleanup, err := routing.Apply(context.Background(), operations(42, 1400, plan, run))
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if len(scripts) != 10 {
		t.Fatal(scripts)
	}
	for _, script := range scripts {
		if !strings.Contains(script, "-InterfaceIndex 42") || !strings.Contains(script, "-PolicyStore ActiveStore") {
			t.Fatal(script)
		}
	}
	if !strings.HasPrefix(scripts[6], "Remove-NetRoute") || !strings.Contains(scripts[6], "2001:db8::/32") {
		t.Fatal(scripts)
	}
}
