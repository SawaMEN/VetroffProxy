package tunnel

import (
	"net/netip"
	"sync"

	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

// UDP streaming may have multiple destinations, but must not forward an
// unsolicited reply from the remote exit to a local application. A bounded
// allowlist records destinations actually requested by this association.
// Hostname requests must be resolved by the authenticated remote exit; the
// local client never performs DNS to validate a reply.
const maxUDPReplyDestinations = 64

type udpReplyDestination struct {
	host string
	port uint16
	ip   netip.Addr // Invalid for upstream-resolved hostnames.
}

type udpReplyGuard struct {
	mu       sync.RWMutex
	requests []udpReplyDestination // Never retain datagram payloads.
}

func (g *udpReplyGuard) remember(request udpproto.Packet) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, existing := range g.requests {
		if existing.host == request.Host && existing.port == request.Port {
			// Refresh recency (LRU) so actively used long-lived flows are not evicted.
			if i != len(g.requests)-1 {
				copy(g.requests[i:], g.requests[i+1:])
				g.requests[len(g.requests)-1] = existing
			}
			return
		}
	}
	if len(g.requests) == maxUDPReplyDestinations {
		copy(g.requests, g.requests[1:])
		g.requests = g.requests[:maxUDPReplyDestinations-1]
	}
	ip, _ := netip.ParseAddr(request.Host)
	g.requests = append(g.requests, udpReplyDestination{host: request.Host, port: request.Port, ip: ip})
}

func (g *udpReplyGuard) matches(wire []byte) bool {
	reply, err := udpproto.Parse(wire)
	if err != nil {
		return false
	}
	return g.matchesPacket(reply)
}

// matchesPacket accepts a decoded packet so the SDK does not parse a reply
// again after validation. Cache request addresses at admission, not per reply.
func (g *udpReplyGuard) matchesPacket(reply udpproto.Packet) bool {
	// Numeric reply origin is mandatory, including for requests that used
	// an upstream-resolved hostname.
	origin, err := netip.ParseAddr(reply.Host)
	if err != nil || origin.Zone() != "" {
		return false
	}
	origin = origin.Unmap()
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, request := range g.requests {
		if request.port != reply.Port {
			continue
		}
		if !request.ip.IsValid() || (request.ip.Zone() == "" && request.ip.Unmap() == origin) {
			return true
		}
	}
	return false
}
