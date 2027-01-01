package vetroff_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	ft "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
)

func TestCongestionSDK(t *testing.T) {
	cfg := ft.ClientConfig{Credentials: ft.Credentials{Username: "user", Password: "password"}, ServerURL: "https://example.invalid", Transport: "h2-connect"}
	original, err := ft.ClientConfigToLink(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.TCPCongestion = "bbr"
	link, err := ft.ClientConfigToLink(cfg)
	if err != nil || link != original {
		t.Fatal("local option changed a portable link", err)
	}
	cfg.TCPCongestion = "invalid-private-value"
	if err := ft.ValidateClientConfig(cfg); !errors.Is(err, congestion.ErrTCP) || strings.Contains(err.Error(), cfg.TCPCongestion) {
		t.Fatal("invalid TCP profile", err)
	}
	cfg.TCPCongestion = "auto"
	cfg.QUICCongestion = "newreno"
	if err := ft.ValidateClientConfig(cfg); !errors.Is(err, congestion.ErrNoQUIC) {
		t.Fatal("QUIC on H2", err)
	}
	cfg.Engine = "necko"
	if err := ft.ValidateClientConfig(cfg); err == nil {
		t.Fatal("managed engine accepted a local congestion override")
	}
	cfg.Engine = ""
	if !neqo.Available {
		cfg.TLSBackend = "go"
	}
	for _, mode := range []string{"h3-connect", "h3-post", "vat"} {
		cfg.Transport = mode
		cfg.H3Fallback = "h2"
		if congestion.ValidateTCP("reno") == nil {
			cfg.TCPCongestion = "reno"
		}
		client, err := ft.NewClient(cfg)
		if err != nil {
			t.Fatal(mode, err)
		}
		status := client.Snapshot().Transport
		client.Close()
		if status.QUICCongestion != "newreno" || status.TCPCongestion != congestion.Canonical(cfg.TCPCongestion) || status.Transport != mode {
			t.Fatal(status)
		}
	}
	cfg.Transport = "h3-post"
	cfg.QUICCongestion = "bbr3"
	if err := ft.ValidateClientConfig(cfg); !errors.Is(err, congestion.ErrQUIC) {
		t.Fatal("unimplemented BBRv3 accepted on QUIC", err)
	}
}

func TestCongestionSocketProtection(t *testing.T) {
	if congestion.ValidateTCP("reno") != nil {
		t.Skip("requires kernel Reno")
	}
	cfg := ft.ClientConfig{Credentials: ft.Credentials{Username: "user", Password: "password"}, ServerURL: "https://127.0.0.1:1", TCPCongestion: "reno"}
	for _, mode := range []string{"h2-connect", "h2-post", "xhttp-stream-one", "xhttp-stream-up", "xhttp-packet-up", "wss"} {
		t.Run(mode, func(t *testing.T) {
			cfg.Transport = mode
			blocked := make(chan struct{}, 1)
			cfg.ProtectSocket = func(fd int) bool {
				select {
				case blocked <- struct{}{}:
				default:
				}
				return false
			}
			c, err := ft.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if c.Status().TCPCongestion != "reno" {
				t.Fatal("lost TCP preference")
			}
			if conn, err := c.DialContext(t.Context(), "tcp", "127.0.0.1:443"); err == nil {
				conn.Close()
				t.Fatal("dial despite rejected protection")
			}
			select {
			case <-blocked:
			default:
				t.Fatal("skipped host protection")
			}
		})
	}
	cfg.ProtectSocket = nil
	cfg.Transport = "h2-connect"
	if !buildinfo.NSSAvailable {
		cfg.TLSBackend = "go"
	}
	cfg.OuterDialContext = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("preflight tried to dial")
		return nil, nil
	}
	if err := ft.ValidateClientConfig(cfg); err != nil {
		t.Fatal(err)
	}
}
