package wintunhost

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
	"golang.org/x/sys/windows"
)

type scriptRunner func(context.Context, string) error

func powershell(ctx context.Context, script string) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	path := filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, path, "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; "+script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("NetTCPIP: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func operations(index, mtu int, plan routing.Plan, run scriptRunner) []routing.Operation {
	operation := func(add, remove string) routing.Operation {
		op := routing.Operation{Add: func(ctx context.Context) error { return run(ctx, add) }}
		if remove != "" {
			op.Remove = func(ctx context.Context) error { return run(ctx, remove) }
		}
		return op
	}
	var ops []routing.Operation
	for _, family := range []string{"IPv4", "IPv6"} {
		if (family == "IPv4" && !plan.HasIPv4()) || (family == "IPv6" && !plan.HasIPv6()) {
			continue
		}
		addr, bits := routing.IPv4Address, 30
		if family == "IPv6" {
			addr, bits = routing.IPv6Address, 64
		}
		ops = append(ops, operation(fmt.Sprintf("Set-NetIPInterface -InterfaceIndex %d -AddressFamily %s -NlMtuBytes %d -InterfaceMetric 1 -PolicyStore ActiveStore", index, family, mtu), ""))
		ops = append(ops, operation(
			fmt.Sprintf("New-NetIPAddress -InterfaceIndex %d -IPAddress '%s' -PrefixLength %d -PolicyStore ActiveStore | Out-Null", index, addr, bits),
			fmt.Sprintf("Remove-NetIPAddress -InterfaceIndex %d -IPAddress '%s' -PolicyStore ActiveStore -Confirm:$false", index, addr)))
	}
	for _, prefix := range plan {
		nextHop := "0.0.0.0"
		if prefix.Addr().Is6() {
			nextHop = "::"
		}
		key := fmt.Sprintf("-InterfaceIndex %d -DestinationPrefix '%s' -NextHop '%s' -PolicyStore ActiveStore", index, prefix, nextHop)
		// Do not take over an already installed exact prefix on any adapter.
		add := fmt.Sprintf("if (Get-NetRoute -DestinationPrefix '%s' -PolicyStore ActiveStore -ErrorAction SilentlyContinue) { throw 'route already exists' }; New-NetRoute %s -RouteMetric 1 | Out-Null", prefix, key)
		ops = append(ops, operation(add, "Remove-NetRoute "+key+" -Confirm:$false"))
	}
	return ops
}

// Configure is restricted to the interface index of a new Wintun adapter.
func (d *Device) Configure(ctx context.Context, name string, mtu int, plan routing.Plan) (func() error, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return routing.Apply(ctx, operations(iface.Index, mtu, plan, powershell))
}
