package routing

import (
	"errors"
	"net/netip"
	"slices"
)

// GuardEndpoints uses the same resolved addresses as the bound dialer.
// No unconfigured destination or broad address range is permitted.
func GuardEndpoints(endpoints []netip.AddrPort) ([]netip.AddrPort, error) {
	if len(endpoints) == 0 || len(endpoints) > 256 {
		return nil, errors.New("egress guard requires 1..256 pinned transport endpoints")
	}
	result := append([]netip.AddrPort(nil), endpoints...)
	for _, endpoint := range result {
		if !endpoint.IsValid() || endpoint.Port() == 0 || !endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().Is4In6() || endpoint.Addr().Zone() != "" {
			return nil, errors.New("invalid egress guard endpoint")
		}
	}
	slices.SortFunc(result, func(a, b netip.AddrPort) int { return a.Compare(b) })
	return slices.Compact(result), nil
}
