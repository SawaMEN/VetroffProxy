//go:build darwin && !ios

package utunhost

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
)

const guardAnchor = "vetroff-tun"

var interfaceName = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_]{0,15}$")

type pfRunner func(context.Context, string, ...string) (string, error)

func pf(ctx context.Context, input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/sbin/pfctl", args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return "", fmt.Errorf("pfctl: %w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return "", fmt.Errorf("pfctl: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func guardRules(tun, outbound string, endpoints []netip.AddrPort) (string, error) {
	if !interfaceName.MatchString(tun) || !interfaceName.MatchString(outbound) || tun == outbound || outbound == "lo0" || !strings.HasPrefix(tun, "utun") {
		return "", errors.New("invalid PF guard interfaces")
	}
	pinned, err := routing.GuardEndpoints(endpoints)
	if err != nil {
		return "", err
	}
	var rules strings.Builder
	fmt.Fprintf(&rules, "pass out quick on %s all keep state\n", tun)
	rules.WriteString("pass out quick on lo0 all keep state\n")
	for _, endpoint := range pinned {
		family := "inet"
		if endpoint.Addr().Is6() {
			family = "inet6"
		}
		fmt.Fprintf(&rules, "pass out quick on %s %s proto tcp from any to %s port %d user root keep state\n", outbound, family, endpoint.Addr(), endpoint.Port())
	}
	rules.WriteString("block drop out quick all\n")
	return rules.String(), nil
}

// An administrator must intentionally install a dedicated root anchor hook
// and enable PF. Never reload pf.conf, enable/disable PF globally, flush
// existing states, or replace nonempty rules belonging to someone else.
func installGuard(ctx context.Context, rules string, run pfRunner) (func() error, error) {
	status, err := run(ctx, "", "-s", "info")
	if err != nil || !strings.Contains(status, "Status: Enabled") {
		return nil, errors.New("PF must already be enabled by the administrator")
	}
	root, err := run(ctx, "", "-sr")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(root), "\n")
	if len(lines) == 0 || (lines[len(lines)-1] != "anchor \""+guardAnchor+"\" all" && lines[len(lines)-1] != "anchor \""+guardAnchor+"\"") {
		return nil, errors.New("PF requires a dedicated final vetroff-tun anchor hook")
	}
	existing, err := run(ctx, "", "-a", guardAnchor, "-sr")
	if err != nil || strings.TrimSpace(existing) != "" {
		return nil, errors.New("PF guard anchor is not empty")
	}
	if _, err := run(ctx, rules, "-a", guardAnchor, "-nf", "-"); err != nil {
		return nil, err
	}
	var once sync.Once
	var cleanupErr error
	cleanup := func() error {
		once.Do(func() {
			c, cancel := routing.CleanupContext()
			defer cancel()
			_, cleanupErr = run(c, "", "-a", guardAnchor, "-F", "rules")
		})
		return cleanupErr
	}
	if _, err := run(ctx, rules, "-a", guardAnchor, "-f", "-"); err != nil {
		return nil, errors.Join(err, cleanup())
	}
	return cleanup, nil
}

func (d *Device) Guard(ctx context.Context, outbound string, endpoints []netip.AddrPort) (func() error, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("PF guard requires root")
	}
	rules, err := guardRules(d.name, outbound, endpoints)
	if err != nil {
		return nil, err
	}
	return installGuard(ctx, rules, pf)
}
