package transportengine

import (
	"strings"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/h2profile"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
)

func TestBrowserProfileFirefox158RequiresNativeNSS(t *testing.T) {
	for _, mode := range []string{"", "h2-connect", "h2-post", "xhttp-stream-one", "xhttp-stream-up", "xhttp-packet-up"} {
		plan, err := Resolve(Config{BrowserProfile: BrowserFirefox158, Transport: mode})
		if !buildinfo.NSSAvailable || !nsstls.SupportsFirefoxProfile(buildinfo.Current().NSSVersion) {
			if err == nil {
				t.Fatalf("browser profile silently selected a non-native backend: %+v", plan)
			}
			continue
		}
		if err != nil {
			t.Fatalf("valid browser profile mode=%q: %v", mode, err)
		}
		wantTransport := mode
		if wantTransport == "" {
			wantTransport = "h2-connect"
		}
		if plan.Engine != "mozilla" || plan.Transport != wantTransport ||
			plan.TLSBackend != "nss" || plan.TLSClientProfile != nsstls.Firefox158 ||
			plan.HTTP2ReceiveProfile != h2profile.Firefox158 {
			t.Fatalf("browser preset lost native preferences: %+v", plan)
		}
	}
}

func TestBrowserProfileFirefox162(t *testing.T) {
	for _, name := range []string{"firefox-162", "firefox-162.0.1"} {
		for _, mode := range []string{"h2-connect", "h2-post", "xhttp-stream-one", "xhttp-stream-up", "xhttp-packet-up", "h3-connect", "h3-post"} {
			cfg, err := resolveBrowserProfile(Config{BrowserProfile: name, Transport: mode})
			if err != nil || cfg.BrowserProfile != BrowserFirefox162 || cfg.Engine != "mozilla" {
				t.Fatalf("profile %q / %s: %+v %v", name, mode, cfg, err)
			}
			p := (Plan{cfg}).profiles()
			if isH3(mode) {
				if p.QUIC != BrowserFirefox162 || p.TLS != "" || p.HTTP2 != "" {
					t.Fatalf("H3 profile leaked TCP settings: %+v", p)
				}
			} else if p.QUIC != "" || p.TLS != nsstls.Firefox162 || p.HTTP2 != h2profile.Firefox162 {
				t.Fatalf("lost TCP profiles: %+v", p)
			}
		}
	}
	for _, cfg := range []Config{
		{BrowserProfile: "firefox-162.0.2"},
		{BrowserProfile: BrowserFirefox162, TLSClientProfile: nsstls.Firefox158},
		{BrowserProfile: BrowserFirefox162, HTTP2ReceiveProfile: h2profile.Firefox158},
	} {
		if _, err := resolveBrowserProfile(cfg); err == nil {
			t.Fatalf("accepted conflicting profiles: %+v", cfg)
		}
	}
}

func TestBrowserProfileFirefox158RejectsIncompatibleOptions(t *testing.T) {
	for _, cfg := range []Config{
		{BrowserProfile: "unrecognized"},
		{BrowserProfile: BrowserFirefox158, Transport: "h3-connect", TLSClientProfile: nsstls.Firefox158},
		{BrowserProfile: BrowserFirefox158, Transport: "h3-post", HTTP2ReceiveProfile: h2profile.Firefox158},
		{BrowserProfile: BrowserFirefox158, Transport: "h3-post", QUICBackend: "quic-go"},
		{BrowserProfile: BrowserFirefox158, Transport: "xhttp-stream-one", TLSBackend: "go"},
		{BrowserProfile: BrowserFirefox158, Transport: "auto"},
		{BrowserProfile: BrowserFirefox158, Transport: "wss"},
		{BrowserProfile: BrowserFirefox158, TLSBackend: "go"},
		{BrowserProfile: BrowserFirefox158, Engine: "necko"},
		{BrowserProfile: BrowserFirefox158, NeckoBundle: "/fake"},
		{BrowserProfile: BrowserFirefox158, TLSClientProfile: "unknown"},
		{BrowserProfile: BrowserFirefox158, HTTP2ReceiveProfile: "unknown"},
	} {
		if plan, err := Resolve(cfg); err == nil {
			t.Fatalf("accepted incompatible profile %+v: %+v", cfg, plan)
		}
	}
}

func TestBrowserProfileFirefox158DoesNotChangeBuiltinDefault(t *testing.T) {
	for _, name := range []string{"", "none"} {
		p, err := Resolve(Config{BrowserProfile: name, Engine: "builtin", Transport: "h2-connect"})
		if err != nil || p.Engine != "builtin" || p.TLSClientProfile != "" || p.HTTP2ReceiveProfile != "" {
			t.Fatalf("disabled browser profile changed builtin: %+v %v", p, err)
		}
	}
}

func TestBrowserProfileExplicitBackendFailureIsClear(t *testing.T) {
	_, err := Resolve(Config{BrowserProfile: BrowserFirefox158, Transport: "h2-connect", TLSBackend: "go"})
	if err == nil || !strings.Contains(err.Error(), "NSS") {
		// No Go TLS fallback is allowed for a pinned native fingerprint.
		t.Fatal("expected explicit NSS requirement", err)
	}
}

func TestMozillaTCPProfilesFollowExactRuntime(t *testing.T) {
	for _, transport := range []string{"h2-connect", "h2-post", "xhttp-stream-one", "xhttp-stream-up", "xhttp-packet-up", "wss"} {
		t.Run(transport, func(t *testing.T) {
			cfg := Config{Transport: transport, TLSClientProfile: "default", HTTP2ReceiveProfile: "default"}
			legacy, err := resolveMozillaTCPProfiles(cfg, nsstls.DefaultProfileNSSVersion)
			if err != nil || legacy.TLSClientProfile != nsstls.Firefox162 {
				t.Fatalf("legacy runtime lost profile: %+v %v", legacy, err)
			}
			if transport != "wss" && legacy.HTTP2ReceiveProfile != h2profile.Firefox162 {
				t.Fatalf("legacy runtime lost H2 profile: %+v", legacy)
			}
			modern, err := resolveMozillaTCPProfiles(cfg, "3.135")
			if err != nil || modern.TLSClientProfile != "default" {
				t.Fatalf("modern runtime must use native defaults: %+v %v", modern, err)
			}
			if transport != "wss" && modern.HTTP2ReceiveProfile != "default" {
				t.Fatalf("modern runtime accidentally forced legacy H2 profile: %+v", modern)
			}
			cfg.TLSClientProfile = nsstls.Firefox162
			if qualified, err := resolveMozillaTCPProfiles(cfg, "3.135"); err != nil || qualified.TLSClientProfile != nsstls.Firefox162 {
				t.Fatalf("explicit 3.135 preset: %+v %v", qualified, err)
			}
			if _, err := resolveMozillaTCPProfiles(cfg, "3.134"); err == nil {
				t.Fatal("explicit incompatible Firefox 162 profile must fail closed")
			}
		})
	}
}

func TestMozillaLinkedRuntimeDefaultProfiles(t *testing.T) {
	if !buildinfo.NSSAvailable {
		t.Skip("NSS-enabled build required")
	}
	p, err := Resolve(Config{Engine: "mozilla", Transport: "h2-post"})
	if err != nil || p.Engine != "mozilla" || p.TLSBackend != "nss" {
		t.Fatalf("ordinary H2 must retain native TLS: %+v %v", p, err)
	}
	if buildinfo.Current().NSSVersion != nsstls.DefaultProfileNSSVersion &&
		(p.TLSClientProfile == nsstls.Firefox162 || p.HTTP2ReceiveProfile == h2profile.Firefox162) {
		t.Fatal("new runtime selected implicit measured profile")
	}
}

func TestBrowserProfileNeqo(t *testing.T) {
	for _, mode := range []string{"h3-connect", "h3-post"} {
		for _, identity := range []string{"", "identity.json"} {
			p, err := Resolve(Config{BrowserProfile: BrowserFirefox162, Transport: mode, RealityFile: identity})
			available := neqo.Available && buildinfo.NSSAvailable && (identity == "" || nsstls.RealityQUICAvailable())
			if !available {
				if err == nil {
					t.Fatalf("%s unexpectedly accepted: %+v", mode, p)
				}
				continue
			}
			if err != nil || p.Engine != "mozilla" || p.QUICBackend != "neqo" || p.profiles().QUIC != BrowserFirefox162 ||
				p.TLSClientProfile != "" || p.HTTP2ReceiveProfile != "" || (identity != "" && p.H3Fallback != "none") {
				t.Fatalf("wrong H3 policy %+v %v", p, err)
			}
		}
	}
}
