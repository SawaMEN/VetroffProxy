//go:build darwin && !ios

package utunhost

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
)

type query func(context.Context, string, ...string) (string, error)

func queryCommand(ctx context.Context, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func validService(service string) bool {
	return service != "" && len(service) <= 128 && strings.TrimSpace(service) == service &&
		!strings.HasPrefix(service, "-") && !strings.ContainsAny(service, "\r\n\x00")
}

// networksetup prints an ordered service line followed by its hardware
// mapping. Refuse ambiguous, disabled or differently mapped services.
func serviceMatches(output, service, outbound string) bool {
	if !validService(service) || outbound == "" {
		return false
	}
	lines := strings.Split(output, "\n")
	matches := 0
	for i, line := range lines {
		prefix, name, ok := strings.Cut(strings.TrimSpace(line), ") ")
		if !ok || name != service || i+1 == len(lines) || !strings.HasPrefix(prefix, "(") || len(prefix) < 2 {
			continue
		}
		// Reject disabled services formatted by networksetup as "(*) <name>".
		enabled := true
		for j := 1; j < len(prefix); j++ {
			if prefix[j] < '0' || prefix[j] > '9' {
				enabled = false
				break
			}
		}
		if !enabled {
			return false
		}
		mapping := strings.TrimSpace(lines[i+1])
		if strings.HasPrefix(mapping, "(Hardware Port: ") && strings.HasSuffix(mapping, ", Device: "+outbound+")") {
			matches++
		} else {
			return false
		}
	}
	return matches == 1
}

func parseDNS(output, service string) ([]string, error) {
	if strings.TrimSpace(output) == "There aren't any DNS Servers set on "+service+"." {
		return nil, nil
	}
	var result []string
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		value := strings.TrimSpace(line)
		if _, err := netip.ParseAddr(value); err != nil {
			return nil, errors.New("cannot establish previous DNS settings")
		}
		result = append(result, value)
	}
	if len(result) > 32 {
		return nil, errors.New("too many prior DNS settings")
	}
	return result, nil
}

func routeUses(output, device string) bool {
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && key == "interface" {
			return strings.TrimSpace(value) == device
		}
	}
	return false
}

func configureDNS(ctx context.Context, device, outbound, service string, dns routing.SystemDNS, run query) (func() error, error) {
	if !dns.Enabled() || !validService(service) {
		return nil, errors.New("invalid system DNS service or addresses")
	}
	const networksetup = "/usr/sbin/networksetup"
	list, err := run(ctx, networksetup, "-listnetworkserviceorder")
	if err != nil || !serviceMatches(list, service, outbound) {
		return nil, errors.New("DNS service must uniquely map to the selected outbound interface")
	}
	for _, resolver := range []netip.Addr{dns.V4, dns.V6} {
		family := "-inet"
		if resolver.Is6() {
			family = "-inet6"
		}
		out, err := run(ctx, "/sbin/route", "-n", "get", family, resolver.String())
		if err != nil || !routeUses(out, device) {
			return nil, errors.New("resolver route does not use TUN")
		}
	}
	read := func(ctx context.Context) ([]string, error) {
		out, err := run(ctx, networksetup, "-getdnsservers", service)
		if err != nil {
			return nil, err
		}
		return parseDNS(out, service)
	}
	previous, err := read(ctx)
	if err != nil {
		return nil, err
	}
	wanted := []string{dns.V4.String(), dns.V6.String()}
	if slices.Equal(previous, wanted) {
		return func() error { return nil }, nil
	}
	set := func(ctx context.Context, values []string) error {
		if len(values) == 0 {
			values = []string{"Empty"}
		}
		_, err := run(ctx, networksetup, append([]string{"-setdnsservers", service}, values...)...)
		return err
	}
	var once sync.Once
	var cleanupErr error
	cleanup := func() error {
		once.Do(func() {
			c, cancel := routing.CleanupContext()
			defer cancel()
			current, err := read(c)
			if err != nil {
				cleanupErr = err
				return
			}
			if slices.Equal(current, previous) {
				return
			}
			// Never overwrite concurrent administrator/DHCP configuration.
			if !slices.Equal(current, wanted) {
				cleanupErr = errors.New("DNS settings changed externally; restore them manually")
				return
			}
			if err := set(c, previous); err != nil {
				cleanupErr = err
				return
			}
			current, err = read(c)
			if err != nil || !slices.Equal(current, previous) {
				cleanupErr = errors.Join(err, errors.New("DNS restoration could not be verified"))
			}
		})
		return cleanupErr
	}
	if err := set(ctx, wanted); err != nil {
		return nil, errors.Join(err, cleanup())
	}
	current, err := read(ctx)
	if err != nil || !slices.Equal(current, wanted) {
		return nil, errors.Join(err, errors.New("system DNS update could not be verified"), cleanup())
	}
	return cleanup, nil
}

func (d *Device) ConfigureDNS(ctx context.Context, outbound, service string, dns routing.SystemDNS) (func() error, error) {
	return configureDNS(ctx, d.name, outbound, service, dns, queryCommand)
}
