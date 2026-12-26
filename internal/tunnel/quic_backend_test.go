package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/h2profile"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
)

type fakeNeqo struct {
	probe func(context.Context, *url.URL) error
	round func(*http.Request) (*http.Response, error)
}

func (f fakeNeqo) Probe(ctx context.Context, u *url.URL) error       { return f.probe(ctx, u) }
func (f fakeNeqo) RoundTrip(r *http.Request) (*http.Response, error) { return f.round(r) }
func (f fakeNeqo) CloseIdleConnections()                             {}

type fakeH2 struct {
	round func(*http.Request) (*http.Response, error)
}

func (f fakeH2) RoundTrip(r *http.Request) (*http.Response, error) { return f.round(r) }
func (f fakeH2) CloseIdleConnections()                             {}
func TestQUICFallbackOnlyBeforeRequestAndOnlyNetwork(t *testing.T) {
	for _, name := range []string{"network", "denied", "trust", "protocol", "canceled", "post-start", "http-status"} {
		t.Run(name, func(t *testing.T) {
			h2Calls, h3Calls := 0, 0
			probe := func(context.Context, *url.URL) error {
				switch name {
				case "network":
					return &neqo.ReachabilityError{Err: context.DeadlineExceeded}
				case "denied":
					return &neqo.ReachabilityError{Err: errors.New("host rejected socket")}
				case "trust":
					return &tls.CertificateVerificationError{Err: errors.New("untrusted")}
				case "protocol":
					return errors.New("ALPN mismatch")
				case "canceled":
					return context.Canceled
				}
				return nil
			}
			h3 := fakeNeqo{probe: probe, round: func(r *http.Request) (*http.Response, error) {
				h3Calls++
				if name == "post-start" {
					return nil, &neqo.ReachabilityError{Err: io.ErrUnexpectedEOF}
				}
				return &http.Response{StatusCode: 403, Body: http.NoBody}, nil
			}}
			h2 := fakeH2{round: func(r *http.Request) (*http.Response, error) {
				h2Calls++
				data, _ := io.ReadAll(r.Body)
				if string(data) != "one copy" {
					t.Error("request body consumed before fallback")
				}
				return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
			}}
			transport := &neqoFallbackTransport{h3: h3, h2: h2}
			req, _ := http.NewRequest("POST", "https://example.org", strings.NewReader("one copy"))
			resp, err := transport.RoundTrip(req)
			if name == "network" {
				if err != nil || resp.StatusCode != 200 || h2Calls != 1 || h3Calls != 0 {
					t.Fatal("network fallback", err, h2Calls, h3Calls)
				}
			} else {
				if h2Calls != 0 {
					t.Fatal("unsafe fallback", name)
				}
				if name == "http-status" && (err != nil || resp.StatusCode != 403) {
					t.Fatal("HTTP failure changed", err)
				}
			}
		})
	}
}
func TestQUICSettingsValidationRollback(t *testing.T) {
	c, _ := testClient(t, http.NotFoundHandler())
	old := c.transport
	for _, args := range []struct {
		backend  string
		fallback bool
		timeout  time.Duration
	}{{"unknown", false, 0}, {"quic-go", true, 0}, {"neqo", false, time.Second}, {"quic-go", false, -1}} {
		if err := c.SetQUICBackend(args.backend, args.fallback, args.timeout); err == nil || c.transport != old || c.quic != (quicSettings{}) {
			t.Fatal("invalid QUIC settings changed transport", args, err)
		}
	}
	if err := c.SetTransport("h3-post"); err != nil {
		t.Fatal(err)
	}
	if !neqo.Available {
		old = c.transport
		if err := c.SetQUICBackend("neqo", false, time.Second); !errors.Is(err, neqo.ErrUnavailable) || c.transport != old || c.quic != (quicSettings{}) {
			t.Fatal("missing backend did not fail closed", err)
		}
	}
}

func TestNativeH2FallbackProfilesMatchNSSRuntime(t *testing.T) {
	receive, client := nativeH2FallbackProfiles(nsstls.DefaultProfileNSSVersion)
	if receive != h2profile.Firefox162 || client != nsstls.Firefox162 {
		t.Fatal("measured NSS runtime lost its H2 fallback profile")
	}
	for _, version := range []string{"3.135", "3.129", ""} {
		receive, client = nativeH2FallbackProfiles(version)
		if receive != "" || client != "" {
			t.Fatalf("NSS %q received a profile from a different runtime", version)
		}
	}
}

func TestConfigureMozillaProfilesAtomic(t *testing.T) {
	c, err := NewClient("https://example.org", "alice", "secret", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	original := c.transport
	err = c.ConfigureMozillaProfiles("h2-post", "example.org", "", MozillaProfiles{TLS: "default", HTTP2: "default"}, false, 0)
	if !buildinfo.NSSAvailable {
		if err == nil || c.transport != original {
			t.Fatalf("unavailable NSS did not preserve the old carrier: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	pool := c.transport.(*identityPool)
	if c.backend != "nss" || pool.backend != "nss" || pool.mode != "h2-post" || pool.policy.SNI != "example.org" {
		t.Fatal("Mozilla H2 did not install the requested native carrier and trust policy")
	}
	if c.quic.backend != "" || c.tlsClientProfile != "" || c.h2ReceiveProfile != "" {
		t.Fatal("unused QUIC or default profile settings were retained")
	}
	// The requested WSS profile is valid by name but incompatible with
	// that carrier, so transport construction itself must fail atomically.
	err = c.ConfigureMozillaProfiles("wss", "other.example.org", "", MozillaProfiles{HTTP2: h2profile.Firefox158}, false, 0)
	if err == nil || c.transport != pool || c.nativeTransport != "h2-post" || c.identity != pool.policy ||
		c.backend != "nss" || c.quic != pool.quic || c.h2ReceiveProfile != "" || c.tlsClientProfile != "" {
		t.Fatalf("failed carrier setup mutated working configuration: %v", err)
	}
	// Neqo must be installed directly, without passing through Go H3.
	err = c.ConfigureMozillaProfiles("h3-connect", "example.org", "", MozillaProfiles{}, true, time.Second)
	if !neqo.Available {
		if !errors.Is(err, neqo.ErrUnavailable) || c.transport != pool || c.nativeTransport != "h2-post" {
			t.Fatalf("unavailable Neqo did not preserve NSS H2: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	next := c.transport.(*identityPool)
	if next == pool || next.mode != "h3-connect" || next.backend != "nss" ||
		next.quic.backend != "neqo" || !next.quic.fallback || next.policy.SNI != "example.org" {
		t.Fatal("Mozilla H3 did not install Neqo and NSS fallback")
	}
	if _, ok := next.base.(*neqoFallbackTransport); !ok {
		t.Fatal("native H3 fallback carrier has the wrong type")
	}
}

func TestUnknownTLSBackendDoesNotSelectGo(t *testing.T) {
	transport, err := makeTLStransport("unknown", &tls.Config{}, "", "", nil)
	if err == nil || transport != nil {
		t.Fatal("unknown backend selected a TLS transport")
	}
}
