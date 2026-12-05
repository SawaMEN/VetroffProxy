//go:build linux

package androidtun

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/profile"
)

func TestInspectNeckoProfile(t *testing.T) {
	cfg := profile.Config{
		Version: 1, Servers: []string{"https://origin.example:8443"},
		Username: "test-user-secret", Password: "test-password-secret",
		SNI: "identity.example", PinSHA256: "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Transport: "h2-connect",
	}
	link, err := profile.Encode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out, err := InspectNeckoProfile(link)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{link, cfg.Servers[0], cfg.Username, cfg.Password, cfg.SNI, cfg.PinSHA256} {
		if strings.Contains(out, secret) {
			t.Fatal("profile data leaked in report")
		}
	}
	var report neckoProfileReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Schema != 1 || report.ProfileVersion != 1 || report.BridgeSchema != 1 ||
		report.Transport != "h2-connect" || report.ServerCount != 1 ||
		report.VPNReady || !report.RequiresSNI || !report.RequiresSPKIPin {
		t.Fatal("incorrect compatibility report")
	}
	for _, blocker := range []string{"tls13-policy-unqualified", "android-vpn-unqualified",
		"sni-not-supported-by-bridge", "spki-pin-not-supported-by-bridge"} {
		if !slices.Contains(report.Blockers, blocker) {
			t.Fatalf("missing blocker: %s", blocker)
		}
	}
}

func TestInspectNeckoProfileMalformed(t *testing.T) {
	encode := func(body string) string {
		return "vetroff://" + base64.RawURLEncoding.EncodeToString([]byte(body))
	}
	const valid = `"servers":["https://origin.example"],"username":"u","password":"p"`
	for _, input := range []string{
		"vetroff://invalid!",
		encode(`{"v":1,"v":1,` + valid + `}`),
		encode(`{"v":1,` + valid + `,"insecure":true}`),
		encode(`{"v":2,` + valid + `}`),
		encode(`{"v":1,` + valid + `,"pin_sha256":"invalid"}`),
		encode(`{"v":1,`+valid+`}`) + "#secret",
		"vetroff://" + strings.Repeat("a", profile.MaxLinkBytes),
	} {
		out, err := InspectNeckoProfile(input)
		if out != "" || err == nil || err.Error() != "invalid connection profile" {
			t.Fatal("malformed profile accepted or error not sanitized")
		}
	}
}

func TestNeckoProfileCompatibilityPolicies(t *testing.T) {
	base := profile.Config{
		Version: 1, Servers: []string{"https://origin.example"}, Username: "u", Password: "p",
	}
	for _, tc := range []struct {
		name   string
		modify func(*profile.Config)
		want   string
	}{
		{"default", func(c *profile.Config) {}, "tls13-policy-unqualified"},
		{"carrier", func(c *profile.Config) { c.Transport = "h2-post" }, "transport-not-supported"},
		{"tls", func(c *profile.Config) { c.TLSBackend = "go" }, "explicit-tls-backend-not-supported"},
		{"cluster", func(c *profile.Config) { c.Servers = append([]string(nil), c.Servers[0], "https://other.example") }, "cluster-policy-not-supported"},
		{"negotiation", func(c *profile.Config) { c.ProtocolPolicy = "strict" }, "negotiation-policy-not-supported"},
		{"padding", func(c *profile.Config) { c.Padding = true }, "traffic-policy-not-supported"},
		{"timeout", func(c *profile.Config) { c.ConnectTimeout = "20s" }, "custom-timeouts-not-supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.modify(&cfg)
			link, err := profile.Encode(cfg)
			if err != nil {
				t.Fatal(err)
			}
			out, err := InspectNeckoProfile(link)
			if err != nil {
				t.Fatal(err)
			}
			var report neckoProfileReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			if report.VPNReady || !slices.Contains(report.Blockers, tc.want) {
				t.Fatal("unsupported policy not reported")
			}
		})
	}
}

func TestDecodeNeckoProfileIdentity(t *testing.T) {
	cfg := profile.Config{
		Version: 1, Servers: []string{"https://Proxy.Example:8443"},
		Username: "test-user", Password: "password:with:colon", Transport: "h2-connect",
		SNI: "Identity.Example", PinSHA256: "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
	link, err := profile.Encode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodeNeckoProfile(link)
	if err != nil {
		t.Fatal(err)
	}
	if p.Host() != "proxy.example" || p.Port() != 8443 || p.Username() != cfg.Username ||
		p.Password() != cfg.Password || p.Transport() != cfg.Transport ||
		p.ServerName() != "identity.example" || p.Pin() != cfg.PinSHA256 {
		t.Fatal("profile identity or credentials changed")
	}
	cfg.Servers = []string{"https://proxy.example"}
	cfg.SNI, cfg.PinSHA256 = "", ""
	cfg.Transport = "h3-connect"
	link, err = profile.Encode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, err = DecodeNeckoProfile(link)
	if err != nil || p.Port() != 443 || p.Transport() != "h3-connect" || p.ServerName() != "" || p.Pin() != "" {
		t.Fatal("default profile not preserved")
	}
}

func TestDecodeNeckoProfileRejectsUnsupported(t *testing.T) {
	base := profile.Config{
		Version: 1, Servers: []string{"https://proxy.example"}, Username: "u", Password: "p",
	}
	for _, tc := range []struct {
		name   string
		modify func(*profile.Config)
	}{
		{"carrier", func(c *profile.Config) { c.Transport = "h2-post" }},
		{"tls-backend", func(c *profile.Config) { c.TLSBackend = "go" }},
		{"cluster", func(c *profile.Config) { c.Servers = []string{"https://proxy.example", "https://other.example"} }},
		{"strict", func(c *profile.Config) { c.ProtocolPolicy = "strict" }},
		{"padding", func(c *profile.Config) { c.Padding = true }},
		{"timeout", func(c *profile.Config) { c.AttemptTimeout = "6s" }},
		{"ipv6-origin", func(c *profile.Config) { c.Servers = []string{"https://[2001:db8::1]"} }},
		{"credential", func(c *profile.Config) { c.Password = "secret with space" }},
		{"long-password", func(c *profile.Config) { c.Password = strings.Repeat("x", 256) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.modify(&cfg)
			link, err := profile.Encode(cfg)
			if err != nil {
				t.Fatal(err)
			}
			p, err := DecodeNeckoProfile(link)
			if p != nil || err == nil || err.Error() != "unsupported Necko connection profile" {
				t.Fatal("unsupported profile accepted or error not sanitized")
			}
		})
	}
	if p, err := DecodeNeckoProfile("vetroff://invalid!"); p != nil || err == nil || err.Error() != "invalid connection profile" {
		t.Fatal("malformed profile accepted")
	}
}
