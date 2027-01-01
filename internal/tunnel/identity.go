package tunnel

import (
	"crypto/tls"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/cluster"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/nodeperf"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
)

type tlsTransport interface {
	http.RoundTripper
	CloseIdleConnections()
}
type identityKey struct {
	origin string
	policy tlsidentity.Policy
}
type identityEntry struct {
	transport tlsTransport
	touched   atomic.Int64
}
type identityPool struct {
	mu               sync.RWMutex
	base             tlsTransport
	monitor          *nodeperf.Monitor
	config           *tls.Config
	backend          string
	mode             string
	quic             quicSettings
	outerDial        contextDial
	h2ReceiveProfile string
	tlsClientProfile string
	xhttpSettings    xhttp.Settings
	auth             string
	primary          string
	policy           tlsidentity.Policy
	// Optional explicit trust policy for each configured origin.
	// Set before Serve, immutable for the lifetime of the transport.
	nodePolicies map[string]tlsidentity.Policy
	entries      map[identityKey]*identityEntry
}

// SetServerIdentity applies only to the primary origin. Other origins keep
// their own hostname, and discovery supplies independent per-node policies.
// Configure before enabling bond/discovery and before serving.
func (c *Client) SetServerIdentity(sni, pin string) error {
	if c.managed != nil {
		return errors.New("configure native Necko identity when creating its helper")
	}
	policy, err := tlsidentity.Normalize(sni, pin)
	if err != nil || c.bondClient != nil || c.bondDiscovery != nil {
		return i18n.Error("invalid TLS identity settings")
	}
	if pool, ok := c.transport.(*identityPool); ok && len(pool.nodePolicies) != 0 {
		return i18n.Error("cannot override TLS identity after per-node SPKI pins have been configured")
	}
	old := c.identity
	c.identity = policy
	backend := c.backend
	if backend == "" {
		backend = "auto"
	}
	if err := c.SetTLSBackend(backend); err != nil {
		c.identity = old
		return err
	}
	return nil
}

func (p *identityPool) forPolicy(origin string, policy tlsidentity.Policy) (tlsTransport, error) {
	if policy == (tlsidentity.Policy{}) {
		return p.base, nil
	}
	key := identityKey{origin: origin, policy: policy}
	now := time.Now().UnixNano()
	p.mu.RLock()
	if e, ok := p.entries[key]; ok {
		e.touched.Store(now)
		tr := e.transport
		p.mu.RUnlock()
		return tr, nil
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.entries[key]; ok {
		e.touched.Store(now)
		return e.transport, nil
	}
	if p.entries == nil {
		p.entries = make(map[identityKey]*identityEntry)
	}
	config := p.config.Clone()
	// Session tickets must not cross origins or pin/SNI rotations, even when
	// operators share ticket keys between servers using different certificates.
	config.ClientSessionCache = tls.NewLRUClientSessionCache(8)
	policy.Apply(config)
	transport, err := makeNativeTransport(p.mode, p.backend, config, p.auth, p.xhttpSettings, p.h2ReceiveProfile, p.tlsClientProfile, p.quic, p.outerDial)
	if err != nil {
		return nil, err
	}
	// Bound idle transport variants during topology/key rotation. Closing idle
	// connections does not interrupt streams using an older topology snapshot.
	if len(p.entries) >= 32 {
		var oldKey identityKey
		hasOld := false
		var oldest int64
		for k, e := range p.entries {
			ts := e.touched.Load()
			if !hasOld || ts < oldest {
				oldKey = k
				oldest = ts
				hasOld = true
			}
		}
		if hasOld {
			p.entries[oldKey].transport.CloseIdleConnections()
			delete(p.entries, oldKey)
		}
	}
	entry := &identityEntry{transport: transport}
	entry.touched.Store(now)
	p.entries[key] = entry
	return transport, nil
}

// Primary identity remains mandatory when discovery spells the same HTTPS
// origin using a different DNS case, numeric port or IPv6 representation.
func sameIdentityOrigin(a, b string) bool {
	if a == b {
		return true
	}
	left, err := cluster.Origin(a)
	if err != nil {
		return false
	}
	right, err := cluster.Origin(b)
	return err == nil && cluster.OriginKey(left) == cluster.OriginKey(right)
}

func (p *identityPool) RoundTrip(r *http.Request) (*http.Response, error) {
	origin := r.URL.Scheme + "://" + r.URL.Host
	policy, pinned := p.nodePolicies[origin]
	if len(p.nodePolicies) != 0 && !pinned {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, errors.New("HTTPS origin lacks a configured SPKI policy")
	}
	if policy == (tlsidentity.Policy{}) && sameIdentityOrigin(origin, p.primary) {
		policy = p.policy
	}
	return p.roundTrip(r, policy)
}
func (p *identityPool) roundTrip(r *http.Request, policy tlsidentity.Policy) (*http.Response, error) {
	transport, err := p.forPolicy(r.URL.Scheme+"://"+r.URL.Host, policy)
	if err != nil {
		if p.monitor != nil {
			p.monitor.Observe(r.URL.Scheme+"://"+r.URL.Host, 0, 0, err)
		}
		// RoundTripper owns closing request bodies, even when selecting the
		// identity-specific transport fails before any network I/O.
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	if policy.SNI != "" && r.Method != http.MethodConnect {
		r = r.Clone(r.Context())
		r.Host = policy.SNI
	}
	if p.monitor != nil {
		return monitoredRoundTrip(p.monitor, transport, r)
	}
	return transport.RoundTrip(r)
}
func (p *identityPool) CloseIdleConnections() {
	p.base.CloseIdleConnections()
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, e := range p.entries {
		e.transport.CloseIdleConnections()
	}
}

type identityView struct {
	pool     *identityPool
	policies map[string]tlsidentity.Policy
}

func (v identityView) RoundTrip(r *http.Request) (*http.Response, error) {
	origin := r.URL.Scheme + "://" + r.URL.Host
	policy := v.policies[origin]
	// Never allow a discovered manifest entry (for example setting SNI without
	// PinSHA256, or a different pin/SNI) to strip or override mandatory primary
	// identity policy pinned by the client.
	if v.pool.policy != (tlsidentity.Policy{}) && sameIdentityOrigin(origin, v.pool.primary) {
		if (policy.PinSHA256 != "" && v.pool.policy.PinSHA256 != "" && policy.PinSHA256 != v.pool.policy.PinSHA256) ||
			(policy.SNI != "" && v.pool.policy.SNI != "" && policy.SNI != v.pool.policy.SNI) {
			if r.Body != nil {
				_ = r.Body.Close()
			}
			return nil, i18n.Error("invalid TLS identity settings")
		}
		if v.pool.policy.PinSHA256 != "" {
			policy.PinSHA256 = v.pool.policy.PinSHA256
		}
		if v.pool.policy.SNI != "" {
			policy.SNI = v.pool.policy.SNI
		}
	}
	if policy == (tlsidentity.Policy{}) {
		return v.pool.RoundTrip(r)
	}
	return v.pool.roundTrip(r, policy)
}

// NetworkChanged refreshes cached reachability across primary and pinned
// identity-specific transports without changing TLS trust, SNI or SPKI policy.
// New per-policy transports created after this snapshot have no stale cache.
func (p *identityPool) NetworkChanged() {
	p.mu.RLock()
	transports := make([]tlsTransport, 0, len(p.entries)+1)
	transports = append(transports, p.base)
	for _, entry := range p.entries {
		transports = append(transports, entry.transport)
	}
	p.mu.RUnlock()
	for _, transport := range transports {
		if notifier, ok := transport.(interface{ NetworkChanged() }); ok {
			notifier.NetworkChanged()
		} else {
			transport.CloseIdleConnections()
		}
	}
}
