package routing

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type DialFunc func(context.Context, string, string) (net.Conn, error)
type LookupFunc func(context.Context, string, string) ([]netip.Addr, error)

func hostKey(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// PrepareOuter resolves the configured origins before routes are installed.
// It permits only these exact hosts and ports; the SDK retains original TLS
// authority. No resolver or unbound dial is used after initialization.
// DNS rotation requires restarting this session.
func PrepareOuter(ctx context.Context, primary string, fallback []string, lookup LookupFunc, dial DialFunc, observe ...func([]netip.AddrPort)) (DialFunc, error) {
	if lookup == nil || dial == nil {
		return nil, errors.New("outer resolver and interface dialer required")
	}
	pinned := make(map[string][]netip.Addr)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for _, raw := range append([]string{primary}, fallback...) {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
			return nil, errors.New("invalid outer HTTPS origin")
		}
		host := hostKey(u.Hostname())
		port := u.Port()
		if port == "" {
			port = "443"
		}
		portNumber, err := strconv.ParseUint(port, 10, 16)
		if err != nil || portNumber == 0 {
			return nil, errors.New("invalid outer HTTPS port")
		}
		port = strconv.FormatUint(portNumber, 10)
		key := net.JoinHostPort(host, port)
		if _, ok := pinned[key]; ok {
			continue
		}
		var candidates []netip.Addr
		if addr, err := netip.ParseAddr(host); err == nil {
			candidates = []netip.Addr{addr}
		} else {
			candidates, err = lookup(ctx, "ip", host)
			if err != nil {
				return nil, errors.New("cannot resolve configured outer origin")
			}
		}
		for _, addr := range candidates {
			addr = addr.Unmap()
			if !addr.IsGlobalUnicast() || addr.Zone() != "" {
				continue
			}
			if len(pinned[key]) >= 32 {
				return nil, errors.New("too many resolved outer addresses")
			}
			pinned[key] = append(pinned[key], addr)
		}
		if len(pinned[key]) == 0 {
			return nil, errors.New("no usable outer address")
		}
	}
	var endpoints []netip.AddrPort
	for key, candidates := range pinned {
		_, port, _ := net.SplitHostPort(key)
		number, _ := strconv.ParseUint(port, 10, 16)
		for _, addr := range candidates {
			endpoints = append(endpoints, netip.AddrPortFrom(addr, uint16(number)))
		}
	}
	for _, callback := range observe {
		if callback != nil {
			callback(append([]netip.AddrPort(nil), endpoints...))
		}
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, errors.New("outer dial only permits TCP")
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, errors.New("invalid outer address")
		}
		candidates := pinned[net.JoinHostPort(hostKey(host), port)]
		if len(candidates) == 0 {
			return nil, errors.New("outer destination not in configured origins")
		}
		var last error
		for _, addr := range candidates {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			family := "tcp6"
			if addr.Is4() {
				family = "tcp4"
			}
			if network != "tcp" && network != family {
				continue
			}
			attempt, stop := context.WithTimeout(ctx, 3*time.Second)
			conn, err := dial(attempt, family, net.JoinHostPort(addr.String(), port))
			stop()
			if err == nil && conn != nil {
				return conn, nil
			}
			if conn != nil {
				conn.Close()
			}
			last = errors.Join(last, err)
		}
		return nil, errors.Join(errors.New("bound outer connection failed"), last)
	}, nil
}

// CheckedBoundDialer ensures that a changed or removed interface cannot
// silently select another route. A new session is required on network change.
func CheckedBoundDialer(name string, index int, dial DialFunc) DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		current, err := InterfaceIndex(name)
		if err != nil || current != index {
			return nil, errors.New("outbound interface changed; restart TUN session")
		}
		return dial(ctx, network, address)
	}
}

func InterfaceIndex(name string) (int, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Index <= 0 || iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || strings.HasPrefix(strings.ToLower(name), "utun") {
		return 0, errors.New("select an existing up non-loopback, non-point-to-point outbound interface")
	}
	return iface.Index, nil
}
