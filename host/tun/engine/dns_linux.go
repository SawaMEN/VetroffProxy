//go:build linux

package engine

import (
	"errors"
	"net/netip"
)

// DNS remapping is limited to already captured IP flows. It does not modify
// resolv.conf or intercept Unix-domain system resolver APIs.
type DNSPolicy struct {
	v4 netip.Addr
	v6 netip.Addr
}

func ParseDNS(v4, v6 string) (DNSPolicy, error) {
	var policy DNSPolicy
	for _, item := range []struct {
		value string
		is4   bool
		dest  *netip.Addr
	}{{v4, true, &policy.v4}, {v6, false, &policy.v6}} {
		if item.value == "" {
			continue
		}
		ip, err := netip.ParseAddr(item.value)
		if err != nil || ip.Is4() != item.is4 || ip.Is4In6() || ip.Zone() != "" ||
			!ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return DNSPolicy{}, errors.New("DNS resolver must be a numeric public unicast address of the specified family")
		}
		*item.dest = ip
	}
	return policy, nil
}

func (p DNSPolicy) target(original netip.AddrPort) netip.AddrPort {
	if original.Port() != 53 {
		return original
	}
	ip := p.v6
	if original.Addr().Is4() {
		ip = p.v4
	}
	if !ip.IsValid() {
		return original
	}
	return netip.AddrPortFrom(ip, 53)
}
