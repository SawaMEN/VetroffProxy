// Package routing manages explicitly selected desktop split routes.
package routing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	IPv4Address = "198.18.255.1"
	IPv4Peer    = "198.18.255.2"
	IPv6Address = "fd76:6574:726f:6666::1"
)

var forbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("198.18.255.0/30"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("fd76:6574:726f:6666::/64"),
}

// Plan is a list of explicitly managed destination prefixes.
type Plan []netip.Prefix

func (p *Plan) String() string {
	parts := make([]string, len(*p))
	for i, prefix := range *p {
		parts[i] = prefix.String()
	}
	return strings.Join(parts, ",")
}

func (p *Plan) Set(value string) error {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix.Addr().Is4In6() {
		return errors.New("route must be an IPv4 or IPv6 CIDR")
	}
	prefix = prefix.Masked()
	if prefix.Bits() < 8 || (!prefix.Addr().Is4() && prefix.Bits() < 16) {
		return errors.New("broad/default routes are not supported by desktop split routing")
	}
	for _, reserved := range forbidden {
		if prefix.Overlaps(reserved) {
			return errors.New("route overlaps a reserved or TUN interface network")
		}
	}
	for _, existing := range *p {
		if prefix.Overlaps(existing) {
			return errors.New("overlapping or duplicate routes")
		}
	}
	if len(*p) >= 64 {
		return errors.New("at most 64 managed routes")
	}
	*p = append(*p, prefix)
	return nil
}

// DefaultCapture supersedes the system default routes without replacing
// them. More-specific existing routes (including local networks) still
// take precedence, so this is not a leak-proof full-device VPN.
// The caller must enforce a bound, allowlisted carrier before activation.
func (p Plan) DefaultCapture(outbound string, enabled bool) (Plan, error) {
	if !enabled {
		return p, nil
	}
	if len(p) != 0 {
		return nil, errors.New("--default-routes cannot be combined with --route")
	}
	if strings.TrimSpace(outbound) == "" {
		return nil, errors.New("--default-routes requires --outbound-interface")
	}
	return Plan{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("::/1"),
		netip.MustParsePrefix("8000::/1"),
	}, nil
}

// ValidateEndpoints deliberately does not resolve DNS names and does not
// install endpoint exceptions. Numeric upstreams outside every selected
// prefix are required until socket/interface binding is implemented.
func (p Plan) ValidateEndpoints(primary string, fallback []string, bond bool) error {
	if len(p) == 0 {
		return nil
	}
	if bond {
		return errors.New("managed desktop routes do not support Bond profiles")
	}
	for _, raw := range append([]string{primary}, fallback...) {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.User != nil {
			return errors.New("managed desktop routes require HTTPS endpoints")
		}
		addr, err := netip.ParseAddr(u.Hostname())
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return errors.New("managed desktop routes require numeric upstream IP addresses")
		}
		addr = addr.Unmap()
		for _, prefix := range p {
			if prefix.Contains(addr) {
				return errors.New("managed route would capture a transport endpoint")
			}
		}
	}
	return nil
}

func (p Plan) HasIPv4() bool {
	for _, prefix := range p {
		if prefix.Addr().Is4() {
			return true
		}
	}
	return false
}

func (p Plan) HasIPv6() bool {
	for _, prefix := range p {
		if prefix.Addr().Is6() {
			return true
		}
	}
	return false
}

// CheckAddresses prevents installing a TUN address overlapping a current
// connected interface network. It never modifies an existing interface.
func (p Plan) CheckAddresses() error {
	if len(p) == 0 {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, iface := range ifaces {
		addresses, err := iface.Addrs()
		if err != nil {
			return err
		}
		for _, address := range addresses {
			existing, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			if (p.HasIPv4() && existing.Overlaps(netip.MustParsePrefix("198.18.255.0/30"))) ||
				(p.HasIPv6() && existing.Overlaps(netip.MustParsePrefix("fd76:6574:726f:6666::/64"))) {
				return errors.New("TUN interface network overlaps an existing interface")
			}
		}
	}
	return nil
}

type Operation struct {
	Add    func(context.Context) error
	Remove func(context.Context) error
}

// Apply rolls back only operations that succeeded, in reverse order. A
// fresh context is used for cleanup even when the caller has canceled.
func Apply(ctx context.Context, operations []Operation) (func() error, error) {
	var applied []Operation
	var once sync.Once
	var cleanupErr error
	cleanup := func() error {
		once.Do(func() {
			for i := len(applied) - 1; i >= 0; i-- {
				if applied[i].Remove == nil {
					continue
				}
				c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				cleanupErr = errors.Join(cleanupErr, applied[i].Remove(c))
				cancel()
			}
		})
		return cleanupErr
	}
	for _, op := range operations {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, cleanup())
		}
		if err := op.Add(ctx); err != nil {
			return nil, errors.Join(fmt.Errorf("managed route setup: %w", err), cleanup())
		}
		applied = append(applied, op)
	}
	return cleanup, nil
}
