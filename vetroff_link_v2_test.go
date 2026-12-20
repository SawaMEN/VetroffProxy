package vetroff_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ft "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
)

func v2Identity(t *testing.T) ft.ClientConfig {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private-identity")
	if err := reality.Generate(dir, "private.example"); err != nil {
		t.Fatal(err)
	}
	return ft.ClientConfig{Credentials: ft.Credentials{Username: "alice", Password: "confidential"}, ServerURL: "https://127.0.0.1:12345", RealityFile: filepath.Join(dir, "client.json"), BrowserProfile: "firefox-162.0.1"}
}

func TestV2RoundTrip(t *testing.T) {
	c := v2Identity(t)
	for _, mode := range []string{"h2-connect", "h2-post", "xhttp-stream-one", "xhttp-stream-up", "xhttp-packet-up", "h3-connect", "h3-post"} {
		t.Run(mode, func(t *testing.T) {
			c.Transport = mode
			link, err := ft.ClientConfigToLink(c)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := ft.ClientConfigFromLink(link)
			if err != nil || cfg.RealityFile != "" || cfg.Reality == nil || cfg.Reality.ServerName != "private.example" || cfg.BrowserProfile != "firefox-162" || cfg.Transport != mode || cfg.Credentials != c.Credentials {
				t.Fatal("incorrect v2 import", err)
			}
			again, err := ft.ClientConfigToLink(cfg)
			if err != nil || again != link {
				t.Fatal("link changed during round trip", err)
			}
			err = ft.ValidateClientLink(link)
			supported := nsstls.RealityAvailable() && (!strings.HasPrefix(mode, "h3-") || neqo.Available && nsstls.RealityQUICAvailable())
			if (err == nil) != supported {
				t.Fatalf("runtime preflight mismatch: %v", err)
			}
			if supported {
				cl, err := ft.NewClientFromLink(link)
				if err != nil {
					t.Fatal(err)
				}
				defer cl.Close()
				data, _ := json.Marshal(cl.Snapshot())
				for _, s := range []string{"alice", "confidential", "private.example", cfg.Reality.PublicKey, cfg.Reality.ShortID, "127.0.0.1"} {
					if bytes.Contains(data, []byte(s)) {
						t.Fatal("status disclosed identity")
					}
				}
			}
		})
	}
	c.RealityFile = ""
	for v := 2; v >= 1; v-- {
		if v == 1 {
			c.BrowserProfile = ""
		}
		link, err := ft.ClientConfigToLink(c)
		if err != nil {
			t.Fatal(err)
		}
		x, err := profile.Decode(link)
		if err != nil || x.Version != v || x.Reality != nil {
			t.Fatal("incorrect TLS link version", err)
		}
	}
}

func TestV2StrictAndPortable(t *testing.T) {
	cfg := v2Identity(t)
	link, err := ft.ClientConfigToLink(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "vetroff://"))
	if err != nil || bytes.Contains(b, []byte("private-identity")) || bytes.Contains(b, []byte("private_key")) {
		t.Fatal("local field exported")
	}
	for _, change := range [][2]string{
		{`"v":2`, `"v":1`}, {`"v":2`, `"v":3`}, {`"security":"reality",`, ""}, {`"security":"reality"`, `"security":"tls"`},
		{`"server_name":`, `"SERVER_NAME":`}, {`"server_name":`, `"server_name":"private.example","server_name":`},
		{`"short_id":`, `"private_key":`}, {`"short_id":`, `"reality_file":"/tmp/path","short_id":`},
		{`"v":2`, `"v":2,"sni":"other.example"`}, {`"v":2`, `"v":2,"bond":true`},
		{"firefox-162", "unknown"}, {"h2-connect", "wss"}, {`"public_key":"`, `"public_key":"!`},
	} {
		replacement := strings.Replace(string(b), change[0], change[1], 1)
		if replacement == string(b) {
			t.Fatal("missing test input", change[0])
		}
		bad := "vetroff://" + base64.RawURLEncoding.EncodeToString([]byte(replacement))
		if _, err := ft.ClientConfigFromLink(bad); err == nil || strings.Contains(err.Error(), "confidential") {
			t.Fatal("malformed profile accepted or leaked", change[0])
		}
	}
	data, err := ft.LinkQRCodePNG(link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = png.Decode(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "link.png")
	if err = profile.WriteQRCode(out, link); err != nil {
		t.Fatal(err)
	}
	if profile.WriteQRCode(out, link) == nil {
		t.Fatal("QR overwritten")
	}
	parsed, _ := ft.ClientConfigFromLink(link)
	cfg.Reality = parsed.Reality
	if _, err = ft.ClientConfigToLink(cfg); err == nil || ft.ValidateClientConfig(cfg) == nil {
		t.Fatal("ambiguous REALITY identity")
	}
}

func TestProtectSocketRefusal(t *testing.T) {
	for _, mode := range []string{"h2-connect", "h2-post", "xhttp-stream-one", "xhttp-stream-up", "xhttp-packet-up", "h3-connect", "h3-post", "wss"} {
		t.Run(mode, func(t *testing.T) {
			if buildinfo.NSSAvailable && !neqo.Available && strings.HasPrefix(mode, "h3-") {
				t.Skip("no Neqo")
			}
			var calls atomic.Int32
			cfg := ft.ClientConfig{ServerURL: "https://127.0.0.1:1", Transport: mode, Credentials: ft.Credentials{Username: "test", Password: "test"},
				ProtectSocket: func(fd int) bool { calls.Add(1); return false }}
			if err := ft.ValidateClientConfig(cfg); err != nil {
				t.Fatal(err)
			}
			c, err := ft.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if calls.Load() != 0 {
				t.Fatal("preflight opened a socket")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn, err := c.DialContext(ctx, "tcp", "192.0.2.1:443")
			if conn != nil {
				conn.Close()
			}
			if err == nil || calls.Load() == 0 || ctx.Err() != nil {
				t.Fatalf("protection was not enforced: calls=%d, error=%v", calls.Load(), err)
			}
			cfg.OuterDialContext = (&net.Dialer{}).DialContext
			if ft.ValidateClientConfig(cfg) == nil {
				t.Fatal("two socket owners accepted")
			}
		})
	}
}
