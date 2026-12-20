package vetroff_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ft "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
)

func TestRealityRejectMixedPolicies(t *testing.T) {
	for _, change := range []func(*ft.ClientConfig){
		func(c *ft.ClientConfig) { c.TLSBackend = "go" },
		func(c *ft.ClientConfig) { c.Engine = "necko" },
		func(c *ft.ClientConfig) { c.QUICBackend = "neqo" },
		func(c *ft.ClientConfig) { c.Transport = "h3-post"; c.QUICBackend = "quic-go" },
		func(c *ft.ClientConfig) { c.Transport = "h3-connect"; c.H3Fallback = "h2" },
		func(c *ft.ClientConfig) { c.Transport = "h3-post"; c.HTTP2ReceiveProfile = "firefox-158" },
		func(c *ft.ClientConfig) { c.Transport = "h3-post"; c.QUICHandshakeTimeout = time.Millisecond },
		func(c *ft.ClientConfig) { c.Transport = "wss" },
		func(c *ft.ClientConfig) { c.Transport = "auto" },
		func(c *ft.ClientConfig) { c.H3Fallback = "h2" },
		func(c *ft.ClientConfig) { c.BrowserProfile = "unknown" },
		func(c *ft.ClientConfig) { c.TLSClientProfile = "unknown" },
		func(c *ft.ClientConfig) { c.CACertFile = "ca.pem" },
		func(c *ft.ClientConfig) { c.ServerName = "other.example" },
		func(c *ft.ClientConfig) { c.SPKIPin = "pin" },
		func(c *ft.ClientConfig) { c.NodePinsFile = "pins.json" },
		func(c *ft.ClientConfig) { c.FallbackServers = []string{"https://other.example"} },
		func(c *ft.ClientConfig) { c.Bond = true },
	} {
		c := ft.ClientConfig{Credentials: ft.Credentials{Username: "test", Password: "secret"}, ServerURL: "https://test.example", RealityFile: "missing"}
		change(&c)
		if client, err := ft.NewClient(c); err == nil || errors.Is(err, os.ErrNotExist) {
			if client != nil {
				client.Close()
			}
			t.Fatalf("incompatible config not rejected before opening files: %v", err)
		}
	}
}

func TestRealityNativeCarriers(t *testing.T) {
	for _, preset := range []string{"", ft.BrowserProfileFirefox162} {
		t.Run("profile="+preset, func(t *testing.T) { testRealityNativeCarriers(t, preset, false) })
		t.Run("v2="+preset, func(t *testing.T) { testRealityNativeCarriers(t, preset, true) })
	}
}
func testRealityNativeCarriers(t *testing.T, preset string, viaLink bool) {
	if !nsstls.RealityAvailable() {
		if os.Getenv("VETROFF_REQUIRE_REALITY") == "1" {
			t.Fatal("missing REALITY NSS hooks")
		}
		t.Skip("requires patched NSS")
	}
	dir := filepath.Join(t.TempDir(), "identity")
	if err := reality.Generate(dir, "test.example"); err != nil {
		t.Fatal(err)
	}
	credentials := ft.Credentials{Username: "test", Password: "secret"}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s, err := ft.NewServer(ft.ServerConfig{Credentials: credentials, AllowPrivateDestinations: true, XHTTPPath: "/test/"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 2)
	servers := 1
	var h3Address string
	modes := []string{"h2-connect", "h2-post", "xhttp-stream-one", "xhttp-stream-up", "xhttp-packet-up"}
	if neqo.Available && nsstls.RealityQUICAvailable() {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		h3Address = udp.LocalAddr().String()
		servers++
		go func() {
			done <- s.ServeHTTP3Context(ctx, udp, ft.ServerHTTPSConfig{RealityFile: filepath.Join(dir, "server.json")})
		}()
		modes = append(modes, "h3-connect", "h3-post")
	} else if neqo.Available && os.Getenv("VETROFF_REQUIRE_REALITY") == "1" {
		t.Fatal("missing REALITY QUIC support")
	}
	go func() {
		done <- s.ServeHTTPSContext(ctx, l, ft.ServerHTTPSConfig{RealityFile: filepath.Join(dir, "server.json")})
	}()
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = c.SetDeadline(time.Now().Add(10 * time.Second)); _, _ = io.Copy(c, c) }()
		}
	}()
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			cfg := ft.ClientConfig{Credentials: credentials, ServerURL: "https://" + l.Addr().String(), RealityFile: filepath.Join(dir, "client.json"), Transport: mode, BrowserProfile: preset}
			if strings.HasPrefix(mode, "xhttp-") {
				cfg.XHTTPPath = "/test/"
			}
			if strings.HasPrefix(mode, "h3-") {
				cfg.ServerURL = "https://" + h3Address
			}
			if mode == "h3-post" {
				cfg.QUICBackend = "neqo"
				cfg.QUICHandshakeTimeout = 3 * time.Second
			}
			var protected atomic.Int32
			if viaLink {
				link, err := ft.ClientConfigToLink(cfg)
				if err != nil {
					t.Fatal(err)
				}
				if err = ft.ValidateClientLink(link); err != nil {
					t.Fatal(err)
				}
				cfg, err = ft.ClientConfigFromLink(link)
				if err != nil || cfg.Reality == nil || cfg.RealityFile != "" {
					t.Fatal("missing inline identity", err)
				}
				cfg.ProtectSocket = func(fd int) bool { protected.Add(1); return fd >= 0 }
			}
			client, err := ft.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if status := client.Status(); status.Security != "reality" || status.BrowserProfile != preset {
				t.Fatalf("profile status: %+v", status)
			}
			if protected.Load() != 0 {
				t.Fatal("setup dialed early")
			}
			if strings.HasPrefix(mode, "h3-") {
				status := client.Status()
				if status.QUICBackend != "neqo" || status.TLSBackend != "nss" || status.H3Fallback != "none" {
					t.Fatalf("unexpected H3 backend %v", status)
				}
			}
			for range 2 {
				setup, stop := context.WithTimeout(t.Context(), 4*time.Second)
				c, err := client.DialContext(setup, "tcp", target.Addr().String())
				stop()
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				if _, err = c.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				var buf [4]byte
				if _, err = io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "ping" {
					t.Fatalf("echo %q %v", buf, err)
				}
				_ = c.Close()
			}
			if viaLink && protected.Load() == 0 {
				t.Fatal("carrier bypassed socket protection")
			}
		})
	}
	cancel()
	for range servers {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("server shutdown timeout")
		}
	}
}
