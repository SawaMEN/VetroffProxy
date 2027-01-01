//go:build !mozilla

package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"syscall"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/bond"
	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/enginestatus"
	"github.com/SawaMEN/VetroffProxy/internal/quicsender"
	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"golang.org/x/net/idna"
)

// Keep the H3 generation pinned from selection through body close. A network
// change detaches both its handshakes and its cooldowns from future requests.
// H2 has an independent pool and never holds a QUIC generation open.
type goH3Fallback struct {
	status *enginestatus.Recorder
	h3     h3RecoveryTransport
	h2     tlsTransport
}

func newGoH3Fallback(config *tls.Config, settings quicSettings, dial contextDial) *goH3Fallback {
	timeout := settings.timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	cfg := config.Clone()
	cfg.NextProtos = []string{http3.NextProtoH3}
	h2, _ := newGoTransportWithProfile(config, "", congestion.TCPDial(dial, settings.tcpCC))
	t := &goH3Fallback{h2: h2, status: settings.status}
	t.h3.newPool = func() h3Pool {
		return &goH3Pool{
			dial: dial, congestion: settings.quicCC, selector: h3Selector{status: settings.status},
			config:  cfg,
			timeout: timeout,
			clients: make(map[string]*http3.ClientConn),
		}
	}
	return t
}

func (t *goH3Fallback) CloseIdleConnections() {
	t.h3.CloseIdleConnections()
	t.h2.CloseIdleConnections()
}

func (t *goH3Fallback) RoundTrip(req *http.Request) (*http.Response, error) {
	if bond.PreferH2(req.Context()) {
		t.status.Route("h2", "vat-recovery")
		return t.h2.RoundTrip(req)
	}
	g := t.h3.acquire()
	p := g.pool.(*goH3Pool)
	// A multiplexed request on a live connection needs no new probe.
	if req.Context().Err() == nil && p.live(req.URL.Host) {
		p.selector.status.Route("h3", "direct")
		return t.h3.roundTrip(g, req)
	}
	useH2, err := p.selector.selectTransport(req.Context(), req.URL, p.check)
	if err == nil {
		err = req.Context().Err()
	}
	if err != nil {
		t.h3.release(g, false)
		var peerErr *quic.TransportError
		if req.Context().Err() == nil && (terminalSetupError(err) || errors.As(err, &peerErr)) {
			bond.RejectedHandshake(req.Context())
		}
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if useH2 {
		bond.SelectedH2(req.Context())
		t.h3.release(g, false)
		return t.h2.RoundTrip(req)
	}
	return t.h3.roundTrip(g, req)
}

type goH3Pool struct {
	congestion string
	dial       contextDial
	selector   h3Selector
	config     *tls.Config
	timeout    time.Duration
	mu         sync.Mutex
	clients    map[string]*http3.ClientConn
}

func (p *goH3Pool) live(host string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	cc := p.clients[host]
	return cc != nil && cc.Context().Err() == nil
}

// Only the owner of the origin's in-flight handshake enters check. Verify TLS
// once and use that same connection for the request. No 0-RTT or probe HTTP
// request is needed, and no transport has seen the request body at this point.
func (p *goH3Pool) check(ctx context.Context, target *url.URL) (bool, error) {
	if p.live(target.Host) {
		return false, nil
	}

	host := target.Hostname()
	if _, err := netip.ParseAddr(host); err != nil {
		name, err := idna.Lookup.ToASCII(host)
		if err != nil {
			return false, err
		}
		host = name
	}
	cfg := p.config.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	port := target.Port()
	if port == "" {
		port = "443"
	}

	// When a host OuterDialContext is installed, the host owns DNS resolution.
	// Only resolve locally when dialing directly without an outer dialer.
	var addr string
	var err error
	if p.dial != nil {
		addr = net.JoinHostPort(host, port)
	} else {
		// Resolve with the caller's context. A DNS failure says nothing about UDP.
		addr, err = resolveQUICAddr(ctx, host, port)
		if err != nil {
			return false, err
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	conn, err := dialQUIC(dialCtx, addr, cfg, quicConfig(p.congestion), p.dial)
	if err != nil {
		if ctx.Err() == nil && unreachableQUIC(err) {
			return true, nil
		}
		return false, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.clients) >= maxReachabilityOrigins {
		for origin, client := range p.clients {
			if client.Context().Err() != nil {
				delete(p.clients, origin)
			}
		}
		if len(p.clients) >= maxReachabilityOrigins {
			_ = conn.CloseWithError(0, "")
			return false, errors.New("HTTP/3 origin capacity reached")
		}
	}
	quicsender.Apply(conn, p.congestion)
	h3 := http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 32 << 10}
	p.clients[target.Host] = h3.NewClientConn(conn)
	return false, nil
}

// Match Go's UDP address preference while keeping DNS cancellation separate
// from the QUIC handshake deadline. DialAddr receives a numeric address only.
func resolveQUICAddr(ctx context.Context, host, port string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(ip.String(), port), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", &net.DNSError{Name: host, Err: "no proxy addresses", IsNotFound: true}
	}
	chosen := ips[0]
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			chosen = ip.Unmap()
			break
		}
	}
	return net.JoinHostPort(chosen.String(), port), nil
}

func unreachableQUIC(err error) bool {
	// Peer QUIC errors, including TLS alerts, are terminal even when wrapped.
	var peer *quic.TransportError
	if errors.As(err, &peer) || terminalSetupError(err) {
		return false
	}
	var timeout *quic.HandshakeTimeoutError
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH)
}

func (p *goH3Pool) RoundTrip(req *http.Request) (*http.Response, error) {
	p.mu.Lock()
	cc := p.clients[req.URL.Host]
	p.mu.Unlock()
	if cc == nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, net.ErrClosed
	}
	resp, err := cc.RoundTrip(req)
	if err != nil && req.Body != nil {
		_ = req.Body.Close()
	}
	return resp, err
}

// Recovery closes a retired pool only after all handshakes and streams drain.
func (p *goH3Pool) Close() error {
	for _, cc := range p.clients {
		_ = cc.CloseWithError(0, "")
	}
	return nil
}
