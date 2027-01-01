// Package transportengine resolves local Vetroff client transport intent.
// It does not change the on-wire protocol or bypass certificate verification.
package transportengine

import (
	"context"
	"errors"
	"fmt"
	firefox "github.com/SawaMEN/VetroffProxy/experiments/firefox-necko"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/browserprofile"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/h2profile"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/tunnel"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
)

// Config is local client policy. It is not serialized into connection links.
// Engine is builtin (default), auto, mozilla (NSS/Neqo) or necko (owned runtime).
type Config struct {
	TCPCongestion, QUICCongestion string
	Reality                       *reality.ClientConfig
	RealityFile                   string
	NeckoBundle                   string
	// AutoNeckoExcluded prevents selecting Necko for features that its runtime cannot enforce.
	// Explicit necko mode still rejects unsupported policy at its existing validation boundary.
	AutoNeckoExcluded    bool
	Engine               string
	Transport            string
	TLSBackend           string
	QUICBackend          string
	H3Fallback           string
	QUICHandshakeTimeout time.Duration
	TLSClientProfile     string
	HTTP2ReceiveProfile  string
	// BrowserProfile selects measured local NSS/H2 or Neqo receive settings.
	BrowserProfile string
}

// Plan is a resolved, build-aware selection of the existing native transports.
// A Mozilla plan requires native NSS and uses Neqo only when compiled in.
type Plan struct{ Config }

// DefaultNeckoBundle discovers a colocated runtime without trusting its contents.
// The full manifest and hashes are verified by Apply before using the runtime.
func DefaultNeckoBundle() string {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return ""
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	dir := filepath.Dir(exe)
	info, err := os.Stat(filepath.Join(dir, "manifest.json"))
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return dir
}

// BrowserFirefox162 uses the measured Firefox 162.0.1 settings.
const BrowserFirefox162 = browserprofile.Firefox162
const BrowserFirefox158 = nsstls.Firefox158

func isH3(mode string) bool { return mode == "h3-connect" || mode == "h3-post" }

// Resolve the local preset before the authentication policy. The same
// preferences apply to PKI and REALITY without changing either trust model.
func resolveBrowserProfile(cfg Config) (Config, error) {
	cfg.BrowserProfile = browserprofile.Canonical(cfg.BrowserProfile)
	if cfg.BrowserProfile == "" || cfg.BrowserProfile == "none" {
		return cfg, nil
	}
	if !browserprofile.IsFirefox(cfg.BrowserProfile) {
		return Config{}, errors.New("unknown browser profile; supported: firefox-162, firefox-158")
	}
	if cfg.NeckoBundle != "" || (cfg.Engine != "" && cfg.Engine != "builtin" && cfg.Engine != "auto" && cfg.Engine != "mozilla") ||
		(cfg.TLSBackend != "" && cfg.TLSBackend != "auto" && cfg.TLSBackend != "nss") || cfg.QUICBackend == "quic-go" {
		return Config{}, errors.New("Firefox profile requires native Mozilla NSS and Neqo for HTTP/3")
	}
	if cfg.Transport == "" {
		cfg.Transport = "h2-connect"
	}
	cfg.Engine = "mozilla"
	switch {
	case isH3(cfg.Transport):
		if (cfg.TLSClientProfile != "" && cfg.TLSClientProfile != "default") || (cfg.HTTP2ReceiveProfile != "" && cfg.HTTP2ReceiveProfile != "default") {
			return Config{}, errors.New("Firefox profile on HTTP/3 cannot use a manual TCP TLS or HTTP/2 profile")
		}
		cfg.TLSClientProfile, cfg.HTTP2ReceiveProfile = "", ""
	case cfg.Transport == "h2-connect" || cfg.Transport == "h2-post" || xhttp.IsMode(cfg.Transport):
		for _, manual := range []string{cfg.TLSClientProfile, cfg.HTTP2ReceiveProfile} {
			if manual != "" && manual != "default" && browserprofile.Canonical(manual) != cfg.BrowserProfile {
				return Config{}, errors.New("browser profile conflicts with manually selected TLS/H2 profiles")
			}
		}
		cfg.TLSClientProfile, cfg.HTTP2ReceiveProfile = cfg.BrowserProfile, cfg.BrowserProfile
	default:
		return Config{}, errors.New("Firefox profile requires H2 or H3 CONNECT/POST or XHTTP over H2")
	}
	return cfg, nil
}

func (p Plan) profiles() tunnel.MozillaProfiles {
	profiles := tunnel.MozillaProfiles{TLS: p.TLSClientProfile, HTTP2: p.HTTP2ReceiveProfile}
	if isH3(p.Transport) && browserprofile.IsFirefox(p.BrowserProfile) {
		profiles.QUIC = p.BrowserProfile
	}
	return profiles
}

// Resolve selects a transport supported by the build and the requested policy.
func Resolve(cfg Config) (Plan, error) {
	cfg.TCPCongestion = congestion.Canonical(cfg.TCPCongestion)
	cfg.QUICCongestion = congestion.Canonical(cfg.QUICCongestion)
	manualSender := cfg.TCPCongestion != "" || cfg.QUICCongestion != ""
	if manualSender {
		if cfg.Engine == "necko" || cfg.NeckoBundle != "" {
			return Plan{}, congestion.ErrManaged
		}
		cfg.AutoNeckoExcluded = true
	}
	if cfg.Transport == "vat" {
		return resolveVAT(cfg)
	}
	cfg, err := resolveBrowserProfile(cfg)
	if err != nil {
		return Plan{}, err
	}
	if cfg.Reality != nil && cfg.RealityFile != "" {
		return Plan{}, reality.ErrConfig
	}
	if cfg.Reality != nil || cfg.RealityFile != "" {
		if cfg.Transport == "" {
			cfg.Transport = "h2-connect"
		}
		h3 := isH3(cfg.Transport)
		if cfg.TLSClientProfile == "default" {
			cfg.TLSClientProfile = ""
		}
		if (!h3 && cfg.Transport != "h2-connect" && cfg.Transport != "h2-post" && !xhttp.IsMode(cfg.Transport)) ||
			(cfg.Engine != "" && cfg.Engine != "auto" && cfg.Engine != "mozilla") ||
			(cfg.TLSBackend != "" && cfg.TLSBackend != "auto" && cfg.TLSBackend != "nss") ||
			nsstls.ValidateClientProfile(cfg.TLSClientProfile) != nil || (h3 && cfg.TLSClientProfile != "") ||
			(cfg.H3Fallback != "" && cfg.H3Fallback != "none" && (!h3 || cfg.H3Fallback != "h2")) ||
			cfg.NeckoBundle != "" || h2profile.Validate(cfg.HTTP2ReceiveProfile) != nil {
			return Plan{}, errors.New("REALITY requires Mozilla H2, H3 or XHTTP with H2 fallback only on H3")
		}
		if h3 {
			if (cfg.QUICBackend != "" && cfg.QUICBackend != "auto" && cfg.QUICBackend != "neqo") ||
				(cfg.HTTP2ReceiveProfile != "" && cfg.HTTP2ReceiveProfile != "default") ||
				(cfg.QUICHandshakeTimeout != 0 && (cfg.QUICHandshakeTimeout < 100*time.Millisecond || cfg.QUICHandshakeTimeout > 10*time.Second)) {
				return Plan{}, reality.ErrConfig
			}
			if !neqo.Available || !nsstls.RealityQUICAvailable() {
				return Plan{}, reality.ErrUnavailable
			}
			cfg.QUICBackend, cfg.HTTP2ReceiveProfile = "neqo", ""
			if cfg.H3Fallback == "" {
				cfg.H3Fallback = "none"
			}
		} else if cfg.QUICHandshakeTimeout != 0 || cfg.QUICBackend != "" {
			return Plan{}, reality.ErrConfig
		}
		if !nsstls.RealityAvailable() {
			return Plan{}, reality.ErrUnavailable
		}
		cfg.Engine, cfg.TLSBackend = "mozilla", "nss"
		return Plan{cfg}, nil
	}
	if buildinfo.MozillaOnly && (cfg.TLSBackend == "go" || cfg.QUICBackend == "quic-go") {
		return Plan{}, errors.New("Mozilla build only supports NSS and Neqo")
	}
	if cfg.NeckoBundle != "" && cfg.Engine != "necko" && cfg.Engine != "auto" {
		return Plan{}, errors.New("Necko bundle requires engine necko or auto")
	}
	switch cfg.Engine {
	case "", "builtin":
		cfg.Engine = "builtin"
		if buildinfo.MozillaOnly {
			if cfg.TLSBackend != "" && cfg.TLSBackend != "auto" && cfg.TLSBackend != "nss" {
				return Plan{}, errors.New("builtin transport requires NSS")
			}
			cfg.TLSBackend = "nss"
			if isH3(cfg.Transport) {
				if cfg.QUICBackend != "" && cfg.QUICBackend != "auto" && cfg.QUICBackend != "neqo" {
					return Plan{}, errors.New("builtin HTTP/3 requires Neqo")
				}
				cfg.QUICBackend = "neqo"
			} else if cfg.QUICBackend == "auto" {
				cfg.QUICBackend = ""
			}
		}
		return Plan{Config: cfg}, nil
	case "auto":
		explicitBundle := cfg.NeckoBundle != ""
		if !explicitBundle {
			cfg.NeckoBundle = DefaultNeckoBundle()
		}
		compatible := (cfg.Transport == "" || cfg.Transport == "auto" || cfg.Transport == "h2-connect" || cfg.Transport == "h2-post" || isH3(cfg.Transport) || xhttp.IsMode(cfg.Transport)) &&
			(cfg.TLSBackend == "" || cfg.TLSBackend == "auto") &&
			(cfg.QUICBackend == "" || cfg.QUICBackend == "auto") &&
			(cfg.H3Fallback == "" || cfg.H3Fallback == "none") &&
			cfg.QUICHandshakeTimeout == 0 &&
			firefox.ValidateProfiles(cfg.Transport, cfg.TLSClientProfile, cfg.HTTP2ReceiveProfile) == nil
		if explicitBundle && !compatible {
			return Plan{}, errors.New("explicit Necko bundle is incompatible with selected transport or TLS/QUIC options")
		}
		// In auto mode, protocol policy can exclude an otherwise compatible bundle.
		if cfg.NeckoBundle != "" && compatible && !cfg.AutoNeckoExcluded {
			cfg.Engine = "necko"
			// An explicitly selected, damaged bundle must fail verification, not
			// silently downgrade to a different TLS or HTTP implementation.
			return Resolve(cfg)
		}
		cfg.NeckoBundle = ""
		h3 := isH3(cfg.Transport)
		// Packaged Linux builds include NSS and managed Necko, but not
		// necessarily native Neqo. Manual senders need native QUIC. Select
		// the builtin pair only when both backends are automatic, before
		// dialing. An explicit Mozilla, Firefox or REALITY policy never
		// reaches this branch. No retries on verification errors.
		if h3 && manualSender && !neqo.Available && !buildinfo.MozillaOnly &&
			(cfg.TLSBackend == "" || cfg.TLSBackend == "auto") &&
			(cfg.QUICBackend == "" || cfg.QUICBackend == "auto") &&
			(cfg.TLSClientProfile == "" || cfg.TLSClientProfile == "default") &&
			(cfg.HTTP2ReceiveProfile == "" || cfg.HTTP2ReceiveProfile == "default") {
			cfg.Engine, cfg.TLSBackend, cfg.QUICBackend = "builtin", "go", "quic-go"
			return Plan{Config: cfg}, nil
		}
		// Native selection must fail closed when Neqo is unavailable.
		if buildinfo.MozillaOnly || buildinfo.NSSAvailable && cfg.TLSBackend != "go" &&
			(!h3 || cfg.QUICBackend == "" || cfg.QUICBackend == "auto" || cfg.QUICBackend == "neqo") {
			cfg.Engine = "mozilla"
			return resolveMozilla(cfg)
		}
		cfg.Engine = "builtin"
		return Plan{Config: cfg}, nil
	case "necko":
		if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
			return Plan{}, errors.New("Necko requires Linux amd64 or ARM64")
		}
		if cfg.Transport == "" || cfg.Transport == "auto" {
			cfg.Transport = "h2-connect"
		}
		if cfg.Transport != "h2-connect" && cfg.Transport != "h2-post" && !isH3(cfg.Transport) && !xhttp.IsMode(cfg.Transport) {
			return Plan{}, errors.New("Necko requires H2/H3 CONNECT, H2/H3 POST or an XHTTP transport")
		}
		if (cfg.TLSBackend != "" && cfg.TLSBackend != "auto") || (cfg.QUICBackend != "" && cfg.QUICBackend != "auto") || (cfg.H3Fallback != "" && cfg.H3Fallback != "none") || cfg.QUICHandshakeTimeout != 0 {
			return Plan{}, errors.New("Necko owns TLS and QUIC backends; backend overrides and fallback are unsupported")
		}
		if err := firefox.ValidateProfiles(cfg.Transport, cfg.TLSClientProfile, cfg.HTTP2ReceiveProfile); err != nil {
			return Plan{}, err
		}
		cfg.QUICBackend = "" // Automatic QUIC is owned by the Necko runtime.
		return Plan{Config: cfg}, nil
	case "mozilla":
		return resolveMozilla(cfg)
	default:
		return Plan{}, fmt.Errorf("unknown transport engine %q (choose builtin, auto, mozilla or necko)", cfg.Engine)
	}
}

func resolveMozilla(cfg Config) (Plan, error) {
	if !buildinfo.NSSAvailable {
		return Plan{}, errors.New("Mozilla engine requires a Linux NSS-enabled build; Go TLS fallback is not allowed")
	}
	if cfg.TLSBackend != "" && cfg.TLSBackend != "auto" && cfg.TLSBackend != "nss" {
		return Plan{}, errors.New("Mozilla engine requires NSS TLS; explicit Go TLS is incompatible")
	}
	cfg.TLSBackend = "nss"

	if cfg.Transport == "" || cfg.Transport == "auto" {
		if neqo.Available {
			cfg.Transport = "h3-post"
		} else {
			cfg.Transport = "h2-connect"
		}
	}

	if isH3(cfg.Transport) {
		if !neqo.Available {
			return Plan{}, fmt.Errorf("Mozilla HTTP/3 requires the experimental Neqo build (Linux amd64, -tags nss,neqo): %w", neqo.ErrUnavailable)
		}
		if cfg.QUICBackend != "" && cfg.QUICBackend != "auto" && cfg.QUICBackend != "neqo" {
			return Plan{}, errors.New("Mozilla HTTP/3 requires Neqo, not quic-go")
		}
		cfg.QUICBackend = "neqo"
		if cfg.H3Fallback == "" {
			cfg.H3Fallback = "h2"
		}
		if cfg.H3Fallback != "h2" && cfg.H3Fallback != "none" {
			return Plan{}, errors.New("Mozilla H3 fallback must be none or h2")
		}
		// The existing native Neqo adapter owns its QUIC TLS and HTTP/3
		// settings. TCP Firefox profiles cannot be applied to that socket.
		if cfg.TLSClientProfile != "" && cfg.TLSClientProfile != "default" {
			return Plan{}, errors.New("TCP TLS client profile cannot be used with Neqo HTTP/3")
		}
		if cfg.HTTP2ReceiveProfile != "" && cfg.HTTP2ReceiveProfile != "default" {
			return Plan{}, errors.New("HTTP/2 receive profile cannot be used with Neqo HTTP/3")
		}
		cfg.TLSClientProfile = ""
		cfg.HTTP2ReceiveProfile = ""
	} else {
		if cfg.QUICBackend != "" && cfg.QUICBackend != "auto" && cfg.QUICBackend != "quic-go" {
			return Plan{}, errors.New("Neqo QUIC backend requires an HTTP/3 transport")
		}
		if cfg.H3Fallback != "" && cfg.H3Fallback != "none" {
			return Plan{}, errors.New("H3 fallback requires an HTTP/3 transport")
		}
		if cfg.QUICHandshakeTimeout != 0 {
			return Plan{}, errors.New("QUIC handshake timeout requires an HTTP/3 transport")
		}
		cfg.QUICBackend = "" // No QUIC backend is used by H2/WSS/XHTTP.
		cfg.H3Fallback = "none"
		var err error
		cfg, err = resolveMozillaTCPProfiles(cfg, buildinfo.Current().NSSVersion)
		if err != nil {
			return Plan{}, err
		}
	}
	return Plan{Config: cfg}, nil
}

// Preserve the original implicit settings on 3.130. Newer qualified
// versions use native defaults unless the caller explicitly opts in.
func resolveMozillaTCPProfiles(cfg Config, nssVersion string) (Config, error) {
	pinned := nssVersion == nsstls.DefaultProfileNSSVersion
	if browserprofile.IsFirefox(cfg.TLSClientProfile) && !nsstls.SupportsFirefoxProfile(nssVersion) {
		return Config{}, errors.New("Firefox TLS client profiles require NSS 3.130 or 3.135")
	}
	if pinned && (cfg.TLSClientProfile == "" || cfg.TLSClientProfile == "default") {
		cfg.TLSClientProfile = nsstls.Firefox162
	}
	switch cfg.Transport {
	case "wss":
		// WSS uses HTTP/1.1 externally; its H2 is carried inside WS.
		if cfg.HTTP2ReceiveProfile != "" && cfg.HTTP2ReceiveProfile != "default" {
			return Config{}, errors.New("WSS cannot use the outer HTTP/2 receive profile")
		}
		cfg.HTTP2ReceiveProfile = ""
	default:
		if pinned && (cfg.HTTP2ReceiveProfile == "" || cfg.HTTP2ReceiveProfile == "default") {
			cfg.HTTP2ReceiveProfile = h2profile.Firefox162
		}
	}
	return cfg, nil
}

// Apply uses the same order as the original CLI/SDK setters. Trust policy
// is installed before the final transport is used. The NSS/Neqo adapters
// continue to enforce CA, SNI, SPKI, ALPN and request-before-fallback rules.
func (p Plan) Apply(c *tunnel.Client, serverName, pin string) error {
	vat := p.Transport == "vat"
	if vat {
		p.Transport = "h3-connect"
	}
	if err := p.apply(c, serverName, pin, nil); err != nil {
		return err
	}
	if err := c.SetCongestion(p.TCPCongestion, p.QUICCongestion); err != nil {
		return err
	}
	if vat {
		return c.ConfigureVAT()
	}
	return nil
}

// ApplyWithDialer transfers physical connections to the host without
// moving TLS verification out of the selected runtime.
func (p Plan) ApplyWithDialer(c *tunnel.Client, serverName, pin string, dial func(context.Context, string, string) (net.Conn, error), fallbacks []string) error {
	if dial == nil {
		return p.Apply(c, serverName, pin)
	}
	if p.Engine == "necko" {
		return p.apply(c, serverName, pin, &firefox.OuterDialer{DialContext: dial, Fallbacks: append([]string(nil), fallbacks...)})
	}
	if err := p.Apply(c, serverName, pin); err != nil {
		return err
	}
	return c.SetOuterDialer(dial)
}

func (p Plan) apply(c *tunnel.Client, serverName, pin string, outer *firefox.OuterDialer) error {
	c.SetProfileStatus(p.Reality != nil || p.RealityFile != "", p.BrowserProfile, p.TLSClientProfile, p.HTTP2ReceiveProfile)
	if p.Reality != nil || p.RealityFile != "" {
		if serverName != "" || pin != "" {
			return errors.New("REALITY identity comes exclusively from its client config")
		}
		var cfg *reality.Client
		var err error
		if p.Reality != nil {
			cfg, err = p.Reality.Client()
		} else {
			cfg, err = reality.LoadClient(p.RealityFile)
		}
		if err != nil {
			return err
		}
		return c.ConfigureReality(cfg, p.Transport, p.profiles(), p.H3Fallback == "h2", p.QUICHandshakeTimeout)
	}
	if p.Engine == "necko" {
		identity, err := tlsidentity.Normalize(serverName, pin)
		if err != nil {
			return err
		}
		verified, err := firefox.VerifyBundle(p.NeckoBundle)
		if err != nil {
			return err
		}
		bundle := filepath.Dir(filepath.Dir(verified))
		config := func(nodePolicies map[string]tlsidentity.Policy) firefox.Config {
			nativeMode := p.Transport
			if nativeMode == "h3-post" {
				nativeMode = "h3-connect"
			}
			if nativeMode != "h3-connect" {
				nativeMode = "h2-connect"
			}
			// MaxConnections admits logical SDK/SOCKS connections. One XHTTP
			// carrier or Bond session can own several native HTTP operations, so
			// applying that same limit here can reject a flow's own GET/POST pair.
			// The helper keeps its separate bounded default of 256 operations;
			// SDK/SOCKS admission continues to enforce the user's logical limit.
			return firefox.Config{Outer: outer, NodePolicies: nodePolicies, ServerName: identity.SNI, SPKIPin: identity.PinSHA256, TLSClientProfile: p.TLSClientProfile, HTTP2ReceiveProfile: p.HTTP2ReceiveProfile, Server: c.ServerURL.String(), Username: c.Username, Password: c.Password, CACert: c.CACertFile, Transport: nativeMode, ConnectTimeoutMS: int(c.ConnectTimeout / time.Millisecond)}
		}
		c.SetManagedHTTPTransportWithIdentity(p.Transport, func(nodes map[string]tlsidentity.Policy) error {
			return config(nodes).ValidateManaged()
		}, func(nodes map[string]tlsidentity.Policy) (tunnel.ManagedTransport, error) {
			return firefox.NewManaged(bundle, config(nodes))
		})
		c.SetEngineStatus("necko", p.Transport, "nss", "necko", "none")
		return nil
	}
	if p.H3Fallback != "" && p.H3Fallback != "none" && p.H3Fallback != "h2" {
		return errors.New("H3 fallback must be none or h2")
	}
	if p.Engine == "mozilla" || p.QUICBackend == "neqo" {
		if p.TLSBackend != "" && p.TLSBackend != "auto" && p.TLSBackend != "nss" {
			return errors.New("Mozilla transport requires NSS TLS")
		}
		if p.QUICBackend == "neqo" && !isH3(p.Transport) {
			return errors.New("Neqo requires h3-post or h3-connect")
		}
		if err := c.ConfigureMozillaProfiles(p.Transport, serverName, pin, p.profiles(), p.H3Fallback == "h2", p.QUICHandshakeTimeout); err != nil {
			return err
		}
		c.SetEngineStatus(p.Engine, p.Transport, "nss", p.QUICBackend, p.H3Fallback)
		return nil
	}
	initialBackend := p.TLSBackend
	if initialBackend == "" {
		initialBackend = "auto"
	}
	if err := c.SetTLSBackend(initialBackend); err != nil {
		return err
	}
	if err := c.SetServerIdentity(serverName, pin); err != nil {
		return err
	}
	if err := c.SetTransport(p.Transport); err != nil {
		return err
	}
	if err := c.SetQUICBackend(p.QUICBackend, p.H3Fallback == "h2", p.QUICHandshakeTimeout); err != nil {
		return err
	}
	if err := c.SetTLSClientProfile(p.TLSClientProfile); err != nil {
		return err
	}
	if err := c.SetHTTP2ReceiveProfile(p.HTTP2ReceiveProfile); err != nil {
		return err
	}
	c.SetEngineStatus(p.Engine, p.Transport, p.TLSBackend, p.QUICBackend, p.H3Fallback)
	return nil
}

// NativeHTTPHeaders reports carriers whose application requests can carry
// padding and protocol negotiation headers through the native HTTP adapter.
func NativeHTTPHeaders(mode string) bool {
	return mode == "h2-post" || mode == "h3-post" || xhttp.IsMode(mode)
}
