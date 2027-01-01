//go:build linux && !android

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

type routePrefixes []netip.Prefix

func (p *routePrefixes) String() string {
	parts := make([]string, len(*p))
	for i, prefix := range *p {
		parts[i] = prefix.String()
	}
	return strings.Join(parts, ",")
}

func (p *routePrefixes) Set(value string) error {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix.Addr().Is4In6() {
		return errors.New("route must be an IPv4 or IPv6 CIDR")
	}
	prefix = prefix.Masked()
	for _, existing := range *p {
		if existing == prefix {
			return errors.New("duplicate managed route")
		}
	}
	if len(*p) >= 64 {
		return errors.New("at most 64 managed routes")
	}
	*p = append(*p, prefix)
	return nil
}

type routePlan struct {
	device   string
	uid      int64
	table    int
	priority int
	prefixes routePrefixes
}

func (p routePlan) validate(realUID, effectiveUID int64) error {
	if len(p.prefixes) == 0 {
		if p.uid != -1 {
			return errors.New("--route-uid requires at least one --route")
		}
		return nil
	}
	if realUID != effectiveUID {
		return errors.New("managed routing does not support setuid execution")
	}
	if p.uid < 1 || p.uid >= 4294967295 || p.uid == realUID {
		return errors.New("managed routing requires a non-root application UID distinct from the host UID")
	}
	if p.table < 10000 || p.table > 60000 || p.priority < 10000 || p.priority > 30000 {
		return errors.New("routing table must be 10000..60000 and priority 10000..30000")
	}
	return nil
}

type ipRunner func(context.Context, ...string) (string, error)

func systemIP() (ipRunner, error) {
	// Never resolve a privileged command through the caller's PATH.
	var binary string
	for _, path := range []string{"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"} {
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			binary = path
			break
		}
	}
	if binary == "" {
		return nil, errors.New("iproute2 is required for managed routing")
	}
	return func(ctx context.Context, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = []string{"LANG=C", "LC_ALL=C"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}, nil
}

type routeOperation struct {
	add    []string
	remove []string
}

func (p routePlan) operations() []routeOperation {
	var operations []routeOperation
	table := strconv.Itoa(p.table)
	for _, family := range []string{"-4", "-6"} {
		var routes []routeOperation
		for _, prefix := range p.prefixes {
			if (family == "-4") != prefix.Addr().Is4() {
				continue
			}
			suffix := []string{"table", table, prefix.String(), "dev", p.device, "proto", "static"}
			routes = append(routes, routeOperation{
				add:    append([]string{family, "route", "add"}, suffix...),
				remove: append([]string{family, "route", "del"}, suffix...),
			})
		}
		if len(routes) == 0 {
			continue
		}
		operations = append(operations, routes...)
		uid := strconv.FormatInt(p.uid, 10)
		suffix := []string{"pref", strconv.Itoa(p.priority), "uidrange", uid + "-" + uid, "lookup", table}
		operations = append(operations, routeOperation{
			add:    append([]string{family, "rule", "add"}, suffix...),
			remove: append([]string{family, "rule", "del"}, suffix...),
		})
	}
	return operations
}

func (p routePlan) preflight(ctx context.Context, run ipRunner) error {
	iface, err := net.InterfaceByName(p.device)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return errors.New("managed routing requires an already configured, up TUN interface")
	}
	return p.checkTables(ctx, run)
}

func (p routePlan) checkTables(ctx context.Context, run ipRunner) error {
	table := strconv.Itoa(p.table)
	priority := strconv.Itoa(p.priority) + ":"
	var has4, has6 bool
	for _, prefix := range p.prefixes {
		if prefix.Addr().Is4() {
			has4 = true
		} else {
			has6 = true
		}
	}
	for _, family := range []string{"-4", "-6"} {
		if (family == "-4" && !has4) || (family == "-6" && !has6) {
			continue
		}
		rules, err := run(ctx, family, "-N", "rule", "show")
		if err != nil {
			return err
		}
		for _, line := range strings.Split(rules, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if fields[0] == priority {
				return errors.New("routing policy priority is already in use")
			}
			for i := 1; i < len(fields); i++ {
				if (fields[i-1] == "lookup" || fields[i-1] == "table") && fields[i] == table {
					return errors.New("routing table is already referenced by a policy rule")
				}
			}
		}
		routes, err := run(ctx, family, "route", "show", "table", table)
		if err != nil && !(strings.Contains(routes, "FIB table does not exist") && ctx.Err() == nil) {
			return err
		}
		if err == nil && strings.TrimSpace(routes) != "" {
			return errors.New("managed routing table is not empty")
		}
	}
	return nil
}

// apply installs only new objects, and rolls back in reverse order. A policy
// rule is installed after its routes and removed before them. The real UID
// of the transport never matches the managed UID, even after DNS changes.
func applyRoutes(ctx context.Context, run ipRunner, ops []routeOperation) (func() error, error) {
	var installed []routeOperation
	var once sync.Once
	var cleanupErr error
	cleanup := func() error {
		once.Do(func() {
			for i := len(installed) - 1; i >= 0; i-- {
				// Cleanup must work even when the main context was canceled.
				// Use a separate bounded context for each exact removal.
				stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_, err := run(stopCtx, installed[i].remove...)
				cancel()
				cleanupErr = errors.Join(cleanupErr, err)
			}
		})
		return cleanupErr
	}
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, cleanup())
		}
		if _, err := run(ctx, op.add...); err != nil {
			return nil, errors.Join(err, cleanup())
		}
		installed = append(installed, op)
	}
	return cleanup, nil
}

func (p routePlan) install(ctx context.Context, run ipRunner) (func() error, error) {
	if err := p.preflight(ctx, run); err != nil {
		return nil, err
	}
	return applyRoutes(ctx, run, p.operations())
}
