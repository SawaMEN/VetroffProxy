package vetroff_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	ft "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/tunnel"
)

func TestCombinationLinks(t *testing.T) {
	cfg := v2Identity(t)
	cfg.FallbackServers = []string{"https://127.0.0.1:12346"}
	cfg.Transport, cfg.H3Fallback = "h3-post", "h2"
	cfg.Bond, cfg.Padding, cfg.AdaptivePadding = true, true, true
	cfg.EnableUDP, cfg.UDPStreaming = true, true
	link, err := ft.ClientConfigToLink(cfg)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ft.ClientConfigFromLink(link)
	if err != nil || decoded.Reality == nil || decoded.H3Fallback != "h2" || !decoded.Bond || !decoded.EnableUDP || !decoded.UDPStreaming || !decoded.Padding || !decoded.AdaptivePadding || len(decoded.FallbackServers) != 1 {
		t.Fatal("combination link lost settings", err)
	}
	cfg.Transport = "h2-connect"
	if _, err = ft.ClientConfigToLink(cfg); err == nil {
		t.Fatal("H3 fallback on H2")
	}
	cfg.Transport = "h3-connect"
	cfg.FallbackServers = []string{cfg.ServerURL}
	if _, err = ft.ClientConfigToLink(cfg); err == nil {
		t.Fatal("duplicate REALITY origin")
	}
}

func TestVATRealityLinkPolicy(t *testing.T) {
	cfg := v2Identity(t)
	cfg.Transport = "vat"
	cfg.EnableUDP = true
	link, err := ft.ClientConfigToLink(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ft.ClientConfigFromLink(link)
	if err != nil || got.Reality == nil || got.Reality.ServerName != "private.example" || !got.Bond || !got.EnableUDP {
		t.Fatal("lost VAT identity", err)
	}
	if !nsstls.RealityQUICAvailable() && ft.ValidateClientConfig(got) == nil {
		t.Fatal("accepted unavailable REALITY backend")
	}
	for _, change := range []func(*ft.ClientConfig){
		func(c *ft.ClientConfig) { c.TLSBackend = "go" },
		func(c *ft.ClientConfig) { c.QUICBackend = "quic-go" },
		func(c *ft.ClientConfig) { c.ServerName = "other.example" },
		func(c *ft.ClientConfig) { c.H3Fallback = "none" },
	} {
		bad := got
		change(&bad)
		if ft.ValidateClientConfig(bad) == nil {
			t.Fatal("accepted incompatible identity or transport")
		}
		if _, err := ft.ClientConfigToLink(bad); err == nil {
			t.Fatal("exported incompatible VAT identity")
		}
	}
}

func TestRealityCombinationLoopback(t *testing.T) {
	if !nsstls.RealityAvailable() {
		t.Skip("requires native REALITY")
	}
	dir := filepath.Join(t.TempDir(), "identity")
	if err := reality.Generate(dir, "test.example"); err != nil {
		t.Fatal(err)
	}
	creds := ft.Credentials{Username: "alice", Password: "secret"}
	s, err := ft.NewServer(ft.ServerConfig{Credentials: creds, BondHub: true, Padding: true, AdaptivePadding: true, EnableUDP: true, AllowPrivateDestinations: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	listen := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	servers := make(chan error, 3)
	count := 2
	a, b := listen(), listen()
	serverPath := filepath.Join(dir, "server.json")
	go func() { servers <- s.ServeHTTPSContext(ctx, a, ft.ServerHTTPSConfig{RealityFile: serverPath}) }()
	// Path B terminates its own inbound session and authenticates a
	// separate REALITY connection to the common exit on path A.
	relay, closeRelay, err := tunnel.NewBondRelayReality("https://"+a.Addr().String(), creds.Username, creds.Password, filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeRelay()
	identity, err := reality.LoadServer(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}
	ingress := &tunnel.Server{Username: creds.Username, Password: creds.Password, Bond: relay}
	serve, err := tunnel.PrepareMozillaTCP(ctx, &http.Server{Handler: ingress, TLSConfig: tlsConfig}, b, tlsConfig.Clone(), 32, identity)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		err := serve()
		if ctx.Err() != nil && !errors.Is(err, tunnel.ErrMozillaTCPShutdown) {
			err = nil
		}
		servers <- err
	}()
	target := listen()
	defer target.Close()
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	base := ft.ClientConfig{Credentials: creds, RealityFile: filepath.Join(dir, "client.json"), ServerURL: "https://" + a.Addr().String(), Padding: true, AdaptivePadding: true, Transport: "h2-connect"}
	exchange := func(t *testing.T, c *ft.Client) {
		t.Helper()
		setup, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		conn, err := c.DialContext(setup, "tcp", target.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = conn.Write([]byte("test")); err != nil {
			t.Fatal(err)
		}
		var buf [4]byte
		if _, err = io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "test" {
			t.Fatal("echo", err)
		}
	}
	t.Run("fallback-server", func(t *testing.T) {
		cfg := base
		unbound := listen()
		cfg.FallbackServers = []string{base.ServerURL}
		cfg.ServerURL = "https://" + unbound.Addr().String()
		unbound.Close()
		c, err := ft.NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		exchange(t, c)
		if len(c.NodeStatuses()) != 2 {
			t.Fatal("did not use alternate origin")
		}
	})
	t.Run("bond", func(t *testing.T) {
		cfg := base
		cfg.Bond = true
		cfg.FallbackServers = []string{"https://" + b.Addr().String()}
		link, err := ft.ClientConfigToLink(cfg)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ft.NewClientFromLink(link)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		exchange(t, c)
		if len(c.NodeStatuses()) != 2 {
			t.Fatal("both paths required")
		}
	})
	for _, mode := range []string{"h3-connect", "h3-post"} {
		t.Run(mode, func(t *testing.T) {
			if !neqo.Available || !nsstls.RealityQUICAvailable() {
				t.Skip("requires Neqo REALITY")
			}
			blackhole, err := net.ListenPacket("udp4", a.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer blackhole.Close()
			cfg := base
			cfg.Transport, cfg.H3Fallback = mode, "h2"
			cfg.QUICHandshakeTimeout = 200 * time.Millisecond
			c, err := ft.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			exchange(t, c)
			if status := c.Status(); status.Security != "reality" || status.LastRoute != "h2" || status.H3Unreachable != 1 || status.H2Selected != 1 {
				t.Fatal(status)
			}
			exchange(t, c)
			if c.Status().LastReason != "cooldown" {
				t.Fatal(c.Status())
			}
			if err = c.NotifyNetworkChange(); err != nil {
				t.Fatal(err)
			}
			exchange(t, c)
			if c.Status().H3Unreachable != 2 {
				t.Fatal(c.Status())
			}
		})
	}
	if neqo.Available && nsstls.RealityQUICAvailable() {
		udp, err := net.ListenPacket("udp4", a.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		count++
		go func() { servers <- s.ServeHTTP3Context(ctx, udp, ft.ServerHTTPSConfig{RealityFile: serverPath}) }()
		t.Run("vat-reality", func(t *testing.T) {
			cfg := base
			cfg.Transport, cfg.Padding, cfg.AdaptivePadding = "vat", false, false
			c, err := ft.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			exchange(t, c)
			if status := c.Status(); status.Security != "reality" || status.H3Selected == 0 || status.H2Selected != 0 {
				t.Fatal(status)
			}
		})
		t.Run("h3-authentication", func(t *testing.T) {
			for _, valid := range []bool{true, false} {
				cfg := base
				cfg.Transport, cfg.H3Fallback = "h3-connect", "h2"
				if !valid {
					cfg.Credentials.Password = "wrong"
				}
				c, err := ft.NewClient(cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if valid {
					exchange(t, c)
				} else {
					setup, stop := context.WithTimeout(t.Context(), 5*time.Second)
					defer stop()
					if conn, err := c.DialContext(setup, "tcp", target.Addr().String()); err == nil {
						conn.Close()
						t.Fatal("incorrect credentials accepted")
					}
				}
				if status := c.Status(); status.LastRoute != "h3" || status.H2Selected != 0 {
					t.Fatal(status)
				}
			}
		})
	}
	cancel()
	for range count {
		select {
		case err := <-servers:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(7 * time.Second):
			t.Fatal("server shutdown stalled")
		}
	}
}
