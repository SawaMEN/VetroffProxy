package transportengine

import (
	"runtime"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
)

func TestAutoEngineSelection(t *testing.T) {
	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		p, err := Resolve(Config{Engine: "auto", NeckoBundle: "/nonexistent/verified-at-apply", Transport: "h3-connect"})
		if err != nil || p.Engine != "necko" || p.Transport != "h3-connect" {
			t.Fatalf("compatible packaged Necko: %+v, %v", p, err)
		}
		p, err = Resolve(Config{Engine: "auto", NeckoBundle: "/nonexistent", Transport: "h2-connect", AutoNeckoExcluded: true})
		if err != nil || p.Engine == "necko" {
			t.Fatalf("unsupported policy selected Necko: %+v %v", p, err)
		}
	}
	p, err := Resolve(Config{Engine: "auto", Transport: "h3-connect", AutoNeckoExcluded: true})
	if buildinfo.NSSAvailable && !neqo.Available {
		if err == nil {
			t.Fatalf("missing Neqo silently selected non-native H3: %+v", p)
		}
	} else {
		if err != nil {
			t.Fatal(err)
		}
		expected := "builtin"
		if buildinfo.NSSAvailable {
			expected = "mozilla"
		}
		if p.Engine != expected || p.Transport != "h3-connect" {
			t.Fatalf("H3 selection must preserve transport: %+v, expected %s", p, expected)
		}
		if buildinfo.NSSAvailable && (p.TLSBackend != "nss" || p.QUICBackend != "neqo") {
			t.Fatalf("native H3 selected a non-Mozilla backend: %+v", p)
		}
	}
	p, err = Resolve(Config{Engine: "auto", Transport: "h2-post", TLSBackend: "go", AutoNeckoExcluded: true})
	if buildinfo.MozillaOnly {
		if err == nil {
			t.Fatal("Mozilla binary accepted explicit Go TLS")
		}
		for _, engine := range []string{"builtin", "mozilla", "auto"} {
			if _, err := Resolve(Config{Engine: engine, Transport: "h3-post", QUICBackend: "quic-go"}); err == nil {
				t.Fatalf("%s accepted quic-go", engine)
			}
		}
		return
	}
	if err != nil || p.Engine != "builtin" {
		t.Fatalf("explicit Go TLS must not select NSS: %+v %v", p, err)
	}
}

func TestNeckoAutomaticQUICSelection(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("native platform")
	}
	for _, engine := range []string{"auto", "necko"} {
		p, err := Resolve(Config{Engine: engine, NeckoBundle: "/verified-at-apply", Transport: "h3-connect", QUICBackend: "auto"})
		if err != nil || p.Engine != "necko" || p.QUICBackend != "" {
			t.Fatalf("automatic QUIC must be owned by Necko: %+v %v", p, err)
		}
	}
}

func TestExplicitNeckoNeverDowngrades(t *testing.T) {
	for _, cfg := range []Config{
		{Engine: "auto", NeckoBundle: "/tmp/necko", Transport: "wss"},
		{Engine: "auto", NeckoBundle: "/tmp/necko", Transport: "h2-connect", TLSBackend: "nss", AutoNeckoExcluded: true},
		{Engine: "auto", NeckoBundle: "/tmp/necko", Transport: "h3-connect", H3Fallback: "h2"},
	} {
		if _, err := Resolve(cfg); err == nil {
			t.Fatalf("auto ignored incompatible explicit Necko bundle: %+v", cfg)
		}
	}
	_, err := Resolve(Config{Engine: "necko", Transport: "wss"})
	if err == nil {
		t.Fatal("explicit necko must reject unsupported transport")
	}
	_, err = Resolve(Config{Engine: "builtin", NeckoBundle: "/tmp/necko"})
	if err == nil {
		t.Fatal("builtin may not accept a Necko bundle")
	}
}

func TestNativeProfileEngineSelection(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("native platform")
	}
	for _, engine := range []string{"auto", "necko"} {
		plan, err := Resolve(Config{Engine: engine, NeckoBundle: "/verified-at-apply", Transport: "h2-post", TLSClientProfile: "firefox-158", HTTP2ReceiveProfile: "firefox-158"})
		if err != nil || plan.Engine != "necko" {
			t.Fatal("native profile selection", plan, err)
		}
	}
	for _, profile := range []Config{{Engine: "necko", Transport: "h3-connect", TLSClientProfile: "firefox-158"}, {Engine: "necko", Transport: "h3-post", HTTP2ReceiveProfile: "firefox-158"}, {Engine: "necko", Transport: "h2-post", TLSClientProfile: "unknown"}} {
		if _, err := Resolve(profile); err == nil {
			t.Fatal("accepted incompatible profile")
		}
	}
}

func TestManualQUICAutoSelection(t *testing.T) {
	for _, transport := range []string{"h3-connect", "h3-post"} {
		for _, cc := range []string{"bbr", "brutal:20", "vegas"} {
			cfg := Config{Engine: "auto", Transport: transport, QUICCongestion: cc, TLSBackend: "auto", QUICBackend: "auto", H3Fallback: "none"}
			p, err := Resolve(cfg)
			if err != nil || p.Transport != transport || p.QUICCongestion != cc || p.H3Fallback != "none" {
				t.Fatalf("sender selection: %+v %v", p, err)
			}
			if neqo.Available {
				if p.Engine != "mozilla" || p.QUICBackend != "neqo" || p.TLSBackend != "nss" {
					t.Fatalf("native QUIC was not preserved: %+v", p)
				}
			} else if p.Engine != "builtin" || p.QUICBackend != "quic-go" || p.TLSBackend != "go" {
				t.Fatalf("missing builtin QUIC: %+v", p)
			}
		}
	}
}

func TestManualQUICRespectsEnginePolicy(t *testing.T) {
	for _, cfg := range []Config{
		{Engine: "auto", TLSBackend: "nss"},
		{Engine: "auto", QUICBackend: "neqo"},
		{Engine: "auto", BrowserProfile: "firefox-162"},
		{Engine: "mozilla"},
		{Engine: "necko"},
		{Engine: "auto", NeckoBundle: "/explicit/bundle"},
	} {
		cfg.QUICCongestion, cfg.Transport = "bbr", "h3-post"
		p, err := Resolve(cfg)
		if err == nil && (p.TLSBackend == "go" || p.QUICBackend == "quic-go" || p.Engine == "necko") {
			t.Fatalf("overrode an explicit backend: %+v -> %+v", cfg, p)
		}
	}
}
