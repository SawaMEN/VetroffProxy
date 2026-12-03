//go:build darwin && !ios

package utunhost

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
)

type command func(context.Context, string, ...string) error

func runCommand(ctx context.Context, path string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func operations(name string, mtu int, plan routing.Plan, run command) []routing.Operation {
	operation := func(path string, add, remove []string) routing.Operation {
		op := routing.Operation{Add: func(ctx context.Context) error { return run(ctx, path, add...) }}
		if remove != nil {
			op.Remove = func(ctx context.Context) error { return run(ctx, path, remove...) }
		}
		return op
	}
	// The interface is owned exclusively by the utun socket. Closing it
	// removes its addresses and MTU configuration.
	ops := []routing.Operation{operation("/sbin/ifconfig", []string{name, "mtu", strconv.Itoa(mtu), "up"}, nil)}
	if plan.HasIPv4() {
		ops = append(ops, operation("/sbin/ifconfig", []string{name, "inet", routing.IPv4Address, routing.IPv4Peer, "netmask", "255.255.255.252", "up"}, nil))
	}
	if plan.HasIPv6() {
		ops = append(ops, operation("/sbin/ifconfig", []string{name, "inet6", routing.IPv6Address, "prefixlen", "64", "alias"}, nil))
	}
	for _, prefix := range plan {
		family := "-inet"
		if prefix.Addr().Is6() {
			family = "-inet6"
		}
		ops = append(ops, operation("/sbin/route",
			[]string{"-n", "add", family, "-net", prefix.String(), "-interface", name},
			[]string{"-n", "delete", family, "-net", prefix.String(), "-interface", name}))
	}
	return ops
}

// Configure installs only explicit routes on the newly opened utun.
func (d *Device) Configure(ctx context.Context, mtu int, plan routing.Plan) (func() error, error) {
	return routing.Apply(ctx, operations(d.name, mtu, plan, runCommand))
}
