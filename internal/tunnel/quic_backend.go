package tunnel

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"syscall"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/bond"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/enginestatus"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
)

func isH3Transport(mode string) bool { return mode == "h3-post" || mode == "h3-connect" }

type quicSettings struct {
	// Both settings travel with the pool, including per-origin TLS identities.
	tcpCC, quicCC string
	profile       string
	backend       string
	fallback      bool
	timeout       time.Duration
	status        *enginestatus.Recorder
}

// SetCongestion applies local sender choices to the resolved transport before
// any connection is opened. Rebuild once and keep the old pool on errors.
func (c *Client) SetCongestion(tcp, quic string) error {
	tcp, quic = congestion.Canonical(tcp), congestion.Canonical(quic)
	if tcp == "" && quic == "" && c.quic.tcpCC == "" && c.quic.quicCC == "" {
		return nil
	}
	if c.managed != nil || c.bondClient != nil || c.bondDiscovery != nil {
		return errors.New("congestion profiles require a native transport before Bond")
	}
	if !isH3Transport(c.nativeTransport) && quic != "" {
		return congestion.ErrNoQUIC
	}
	if isH3Transport(c.nativeTransport) && !c.quic.fallback && tcp != "" {
		return congestion.ErrNoTCP
	}
	if err := congestion.ValidateTCP(tcp); err != nil {
		return err
	}
	if err := congestion.ValidateQUIC(quic, c.quic.backend); err != nil {
		return err
	}
	old := c.quic
	c.quic.tcpCC, c.quic.quicCC = tcp, quic
	if err := c.SetTLSBackend(c.backend); err != nil {
		c.quic = old
		return err
	}
	return nil
}

// SetQUICBackend configures HTTP/3 CONNECT and POST. Configure after SetTransport and
// before bond/Serve. Mozilla builds only accept Neqo for HTTP/3.
func (c *Client) SetQUICBackend(backend string, h2Fallback bool, timeout time.Duration) error {
	if buildinfo.MozillaOnly {
		if backend == "" || backend == "auto" {
			backend = ""
			if isH3Transport(c.nativeTransport) {
				backend = "neqo"
			}
		} else if backend != "neqo" {
			return errors.New("Mozilla build requires Neqo for HTTP/3")
		}
	} else if backend == "" {
		backend = "quic-go"
	}
	if backend != "" && backend != "quic-go" && backend != "neqo" {
		return errors.New("QUIC backend must be quic-go or neqo")
	}
	if c.bondClient != nil || c.bondDiscovery != nil {
		return errors.New("configure QUIC before enabling bond")
	}
	if err := validateQUICHandshakeTimeout(timeout); err != nil {
		return err
	}
	if (h2Fallback || timeout != 0) && !isH3Transport(c.nativeTransport) {
		return errors.New("QUIC fallback/timeout options require h3-post or h3-connect")
	}
	if backend == "neqo" && !isH3Transport(c.nativeTransport) {
		return errors.New("Neqo requires h3-post or h3-connect")
	}
	if backend == "neqo" && c.backend == "go" {
		return errors.New("Neqo uses NSS; TLS backend go is incompatible")
	}
	old := c.quic
	c.quic = quicSettings{backend: backend, fallback: h2Fallback, timeout: timeout, status: c.status}
	if err := c.SetTLSBackend(c.backend); err != nil {
		c.quic = old
		return err
	}
	return nil
}

func validateQUICHandshakeTimeout(timeout time.Duration) error {
	if timeout < 0 || timeout > 10*time.Second || (timeout > 0 && timeout < 100*time.Millisecond) {
		return errors.New("QUIC handshake timeout must be 100ms through 10s")
	}
	return nil
}

// One probe is shared by simultaneous requests to the same origin. Waiting
// callers keep their own contexts and their request bodies untouched.
type h3Probe struct {
	done       chan struct{}
	err        error
	useH2      bool
	retry      bool // owner request canceled or network changed mid-probe
	generation uint64
}

type neqoFallbackTransport struct {
	h3 neqo.Transport
	h2 tlsTransport
	h3Selector
}

// Both backends share one pre-request decision per origin. Each backend
// retains ownership of its verified connection and classifies its own dial errors.
type h3Selector struct {
	mu         sync.Mutex
	until      map[string]time.Time
	probes     map[string]*h3Probe
	generation uint64
	status     *enginestatus.Recorder
}

const h3RetryAfter = 30 * time.Second
const maxReachabilityOrigins = 8

// An unreachable result is possible only before opening any HTTP stream.
// Trust, authentication, protocol and HTTP errors never authorize fallback.
func (t *h3Selector) selectTransport(ctx context.Context, target *url.URL, check func(context.Context, *url.URL) (unreachable bool, err error)) (bool, error) {
	origin := target.Scheme + "://" + target.Host
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		t.mu.Lock()
		if time.Now().Before(t.until[origin]) && !bond.RetryH3(ctx) {
			t.mu.Unlock()
			t.status.Route("h2", "cooldown")
			return true, nil
		}
		if existing := t.probes[origin]; existing != nil {
			t.mu.Unlock()
			select {
			case <-existing.done:
				// A network event may arrive after a completed probe but
				// before this waiter observes it. Discard that result too.
				t.mu.Lock()
				stale := existing.retry || t.generation != existing.generation
				t.mu.Unlock()
				if stale {
					continue
				}
				if existing.err == nil {
					if existing.useH2 {
						t.status.Route("h2", "unreachable")
					} else {
						t.status.Route("h3", "probe")
					}
				}
				return existing.useH2, existing.err
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
		if t.probes == nil {
			t.probes = make(map[string]*h3Probe)
		}
		probe := &h3Probe{
			done:       make(chan struct{}),
			generation: t.generation,
		}
		t.probes[origin] = probe
		t.mu.Unlock()

		// No HTTP stream, credentials or request body have been sent.
		t.status.BeginProbe()
		unreachable, err := check(ctx, target)
		canceled := ctx.Err() != nil
		switch {
		case canceled:
			t.status.EndProbe("canceled")
		case unreachable:
			t.status.EndProbe("unreachable")
		case err == nil:
			t.status.EndProbe("reachable")
		default:
			t.status.EndProbe("rejected")
		}

		t.mu.Lock()
		if t.probes[origin] == probe {
			delete(t.probes, origin)
		}
		if t.generation != probe.generation || canceled {
			probe.retry = true
		} else if unreachable {
			probe.useH2 = true
			if t.until == nil {
				t.until = make(map[string]time.Time)
			}
			// Bound entries, favoring the earliest expiry on eviction.
			if len(t.until) >= maxReachabilityOrigins {
				var evict string
				var earliest time.Time
				for key, expiry := range t.until {
					if evict == "" || expiry.Before(earliest) {
						evict, earliest = key, expiry
					}
				}
				delete(t.until, evict)
			}
			t.until[origin] = time.Now().Add(h3RetryAfter)
		} else {
			probe.err = err
			// A successful probe restores H3 preference for the origin.
			if err == nil {
				delete(t.until, origin)
			}
		}
		close(probe.done)
		t.mu.Unlock()

		if canceled {
			return false, ctx.Err()
		}
		if probe.retry {
			continue
		}
		if probe.useH2 {
			t.status.Route("h2", "unreachable")
		} else if probe.err == nil {
			t.status.Route("h3", "probe")
		}
		return probe.useH2, probe.err
	}
}

func (t *neqoFallbackTransport) check(ctx context.Context, target *url.URL) (bool, error) {
	err := t.h3.Probe(ctx, target)
	var unreachable *neqo.ReachabilityError
	// A host-supplied UDP dialer can return a policy rejection, which the
	// Neqo actor also wraps as ReachabilityError. Do not retry that over TCP.
	if errors.As(err, &unreachable) && ctx.Err() == nil && (errors.Is(unreachable.Err, context.DeadlineExceeded) || errors.Is(unreachable.Err, syscall.ETIMEDOUT) ||
		errors.Is(unreachable.Err, syscall.ECONNREFUSED) || errors.Is(unreachable.Err, syscall.ENETUNREACH) ||
		errors.Is(unreachable.Err, syscall.EHOSTUNREACH)) {
		t.h3.CloseIdleConnections()
		return true, nil
	}
	return false, err
}

func (t *neqoFallbackTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if bond.PreferH2(r.Context()) {
		t.status.Route("h2", "vat-recovery")
		return t.h2.RoundTrip(r)
	}
	// A multiplexed request on an already-connected Neqo origin needs no new
	// probe and must not consume a stream slot inside Probe().
	if live, ok := t.h3.(interface{ Live(*url.URL) bool }); ok && r.Context().Err() == nil && live.Live(r.URL) {
		t.status.Route("h3", "direct")
		return t.h3.RoundTrip(r)
	}
	// The original HTTP request and its body are never replayed or cloned.
	// After selecting a backend, all errors and HTTP statuses are terminal
	// for this request (including failures after H3 stream creation).
	useH2, err := t.selectTransport(r.Context(), r.URL, t.check)
	if err == nil {
		err = r.Context().Err()
	}
	if err != nil {
		if r.Context().Err() == nil && !errors.Is(err, neqo.ErrCapacity) {
			bond.RejectedHandshake(r.Context())
		}
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	if useH2 {
		bond.SelectedH2(r.Context())
		return t.h2.RoundTrip(r)
	}
	return t.h3.RoundTrip(r)
}

// NetworkChanged is invoked by a platform integrator after an observed
// connectivity change. A generation prevents old in-flight probes from
// poisoning the new network's reachability cache.
func (t *neqoFallbackTransport) NetworkChanged() {
	t.mu.Lock()
	clear(t.until)
	t.generation++
	t.mu.Unlock()
	// Do not tear down active streams: close only idle connections.
	t.h3.CloseIdleConnections()
	t.h2.CloseIdleConnections()
}

func (t *neqoFallbackTransport) CloseIdleConnections() {
	t.h3.CloseIdleConnections()
	t.h2.CloseIdleConnections()
}
