//go:build darwin && !ios

package utunhost

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
)

func TestManagedRouteSmoke(t *testing.T) {
	if os.Getenv("VETROFF_UTUN_TEST") != "1" {
		t.Skip("requires explicit privileged utun smoke test")
	}
	var plan routing.Plan
	if err := plan.Set("192.0.2.222/32"); err != nil {
		t.Fatal(err)
	}
	if err := plan.CheckAddresses(); err != nil {
		t.Fatal(err)
	}
	device, err := Open("utun")
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	cleanup, err := device.Configure(context.Background(), 1500, plan)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Error(err)
		}
	}()
	out, err := exec.Command("/sbin/route", "-n", "get", "192.0.2.222").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "interface: "+device.Name()) {
		t.Fatalf("route not attached to utun: %s: %v", out, err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	out, _ = exec.Command("/sbin/route", "-n", "get", "192.0.2.222").CombinedOutput()
	if strings.Contains(string(out), "interface: "+device.Name()) {
		t.Fatalf("managed route survived cleanup: %s", out)
	}
}
