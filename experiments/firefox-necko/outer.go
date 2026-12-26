package firefox

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/cluster"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
)

// OuterDialer supplies connected host-owned carriers. The helper speaks TLS
// and QUIC to a fixed loopback route per origin. The bridge only forwards
// encrypted bytes and has no target selection protocol or direct dial path.
type OuterDialer struct {
	DialContext func(context.Context, string, string) (net.Conn, error)
	Fallbacks   []string
}

type outerRoute struct {
	target, local string
	policy        tlsidentity.Policy
	dial          func(context.Context, string, string) (net.Conn, error)
	timeout       time.Duration
	opening       atomic.Int32
}

type outerRoutes struct {
	routes  map[string]*outerRoute
	primary *outerRoute
	workers sync.WaitGroup
}

func outerTargets(cfg Config, extra []string) ([]*outerRoute, error) {
	if len(extra) > 7 {
		return nil, errors.New("too many Necko outer origins")
	}
	routes := make([]*outerRoute, 0, 1+len(extra))
	seen := make(map[string]bool)
	for i, raw := range append([]string{cfg.Server}, extra...) {
		u, err := cluster.Origin(raw)
		if err != nil {
			return nil, err
		}
		target, err := nativeOriginKey(u)
		if err != nil || seen[target] {
			return nil, errors.New("invalid or duplicate Necko outer origin")
		}
		seen[target] = true
		var policy tlsidentity.Policy
		if len(cfg.NodePolicies) > 0 {
			var ok bool
			policy, ok = cfg.NodePolicies["https://"+target]
			if !ok {
				return nil, errors.New("missing Necko outer origin pin")
			}
		} else if i == 0 {
			policy = tlsidentity.Policy{SNI: cfg.ServerName, PinSHA256: cfg.SPKIPin}
		}
		// Never substitute the bridge address for the certificate identity.
		if policy.SNI == "" {
			host, _, _ := net.SplitHostPort(target)
			if host != "127.0.0.1" {
				policy, err = tlsidentity.Normalize(host, policy.PinSHA256)
				if err != nil {
					return nil, errors.New("Necko outer dialer requires a DNS name or explicit verified SNI for an IP origin")
				}
			}
		}
		routes = append(routes, &outerRoute{target: target, policy: policy, timeout: time.Duration(cfg.ConnectTimeoutMS) * time.Millisecond})
	}
	return routes, nil
}

// ValidateManaged applies the same origin and identity checks as startup
// before allocating a loopback route or spawning the native process.
func (cfg Config) ValidateManaged() error {
	normalized, err := cfg.normalize()
	if err != nil || normalized.Outer == nil {
		return err
	}
	if normalized.Outer.DialContext == nil {
		return errors.New("missing Necko outer dialer")
	}
	_, err = outerTargets(normalized, normalized.Outer.Fallbacks)
	return err
}

func newOuterRoutes(ctx context.Context, cfg Config, host *OuterDialer) (*outerRoutes, error) {
	routes, err := outerTargets(cfg, host.Fallbacks)
	if err != nil {
		return nil, err
	}
	if host.DialContext == nil {
		return nil, errors.New("missing Necko outer dialer")
	}
	o := &outerRoutes{routes: make(map[string]*outerRoute), primary: routes[0]}
	for _, r := range routes {
		r.dial = host.DialContext
		o.routes[r.target] = r
		if cfg.Transport == "h3-connect" {
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				return o, err
			}
			r.local = socket.LocalAddr().String()
			o.workers.Go(func() { r.serveUDP(ctx, socket) })
		} else {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				return o, err
			}
			r.local = l.Addr().String()
			o.workers.Go(func() { r.serveTCP(ctx, l) })
		}
	}
	return o, nil
}

func (r *outerRoute) connect(ctx context.Context, network string) net.Conn {
	setup, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	conn, err := r.dial(setup, network, r.target)
	if err != nil || setup.Err() != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil
	}
	return conn
}

func (r *outerRoute) serveTCP(ctx context.Context, l net.Listener) {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	defer l.Close()
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, 32)
	for {
		local, err := l.Accept()
		if err != nil {
			return
		}
		if r.opening.Load() == 0 {
			local.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			local.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			defer local.Close()
			remote := r.connect(ctx, "tcp")
			if remote == nil {
				return
			}
			defer remote.Close()
			stop := context.AfterFunc(ctx, func() { local.Close(); remote.Close() })
			defer stop()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, err := io.Copy(remote, local)
				if cw, ok := remote.(interface{ CloseWrite() error }); ok && err == nil && cw.CloseWrite() == nil {
					return
				}
				remote.Close()
			}()
			_, _ = io.Copy(local, remote)
			local.Close()
			remote.Close()
			<-done
		})
	}
}

// Each Gecko QUIC socket owns one connected host UDP socket. Preserve
// datagram boundaries and return replies only to the same loopback peer.
func (r *outerRoute) serveUDP(ctx context.Context, socket *net.UDPConn) {
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	defer socket.Close()
	var wg sync.WaitGroup
	defer wg.Wait()
	var mu sync.Mutex
	peers := make(map[netip.AddrPort]net.Conn)
	var buf [65536]byte
	for {
		n, peer, err := socket.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return
		}
		if n == 0 || !peer.Addr().IsLoopback() {
			continue
		}
		mu.Lock()
		remote, full := peers[peer], len(peers) >= 32
		mu.Unlock()
		if remote == nil {
			if full || r.opening.Load() == 0 {
				continue
			}
			remote = r.connect(ctx, "udp")
			if remote == nil {
				continue
			}
			mu.Lock()
			peers[peer] = remote
			mu.Unlock()
			wg.Go(func() {
				defer func() { mu.Lock(); delete(peers, peer); mu.Unlock() }()
				defer remote.Close()
				stop := context.AfterFunc(ctx, func() { remote.Close() })
				defer stop()
				var reply [65536]byte
				for {
					_ = remote.SetReadDeadline(time.Now().Add(time.Minute))
					n, err := remote.Read(reply[:])
					if err != nil {
						return
					}
					if _, err = socket.WriteToUDPAddrPort(reply[:n], peer); err != nil {
						return
					}
				}
			})
		}
		_ = remote.SetWriteDeadline(time.Now().Add(r.timeout))
		if written, err := remote.Write(buf[:n]); err != nil || written != n {
			remote.Close()
		}
	}
}
