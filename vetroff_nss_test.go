//go:build nss && cgo && linux

package vetroff_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	ft "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/transportengine"
)

func TestPublicNSSDialHalfClose(t *testing.T) { testPublicDialHalfCloseAndSetupContext(t, "nss") }

func TestPublicNSSClosePendingDial(t *testing.T) { testPublicCloseCancelsPendingDial(t, "nss") }

func TestPublicNSSMozillaProfile(t *testing.T) {
	if nsstls.Version() != "3.130" {
		t.Skip("requires pinned NSS runtime")
	}
	testPublicDialHalfCloseAndSetupContext(t, "nss", ft.TLSClientFirefox158)
}

func TestPublicNSSOuterDialerTrustAndTransport(t *testing.T) {
	credentials := ft.Credentials{Username: "alice", Password: "secret"}
	server, err := ft.NewServer(ft.ServerConfig{Credentials: credentials, AllowPrivateDestinations: true})
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		server.ServeHTTP(w, r)
	}))
	endpoint.EnableHTTP2 = true
	endpoint.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	endpoint.StartTLS()
	defer endpoint.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: endpoint.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(endpoint.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	authority := net.JoinHostPort("example.com", port)
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	for _, tc := range []struct {
		name, engine, mode, sni, pin string
		success                      bool
	}{
		{"default-connect", "", "h2-connect", "", tlsidentity.Pin(endpoint.Certificate()), true},
		{"mozilla-post", "mozilla", "h2-post", "", tlsidentity.Pin(endpoint.Certificate()), true},
		{"auto-post", "auto", "h2-post", "", tlsidentity.Pin(endpoint.Certificate()), true},
		{"wrong-name", "mozilla", "h2-connect", "wrong.invalid", "", false},
		{"wrong-pin", "mozilla", "h2-connect", "", "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			before := requests.Load()
			client, err := ft.NewClient(ft.ClientConfig{
				Engine: tc.engine, Transport: tc.mode, ServerURL: "https://" + authority,
				Credentials: credentials, CACertFile: ca, ServerName: tc.sni, SPKIPin: tc.pin,
				OuterDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					calls.Add(1)
					if _, ok := ctx.Deadline(); !ok {
						return nil, errors.New("outer dialer context lacks a deadline")
					}
					if addr != authority || network != "tcp" {
						return nil, errors.New("unexpected outer carrier address")
					}
					return (&net.Dialer{}).DialContext(ctx, network, endpoint.Listener.Addr().String())
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if status := client.Status(); status.TLSBackend != "nss" {
				t.Fatalf("expected NSS, got %+v", status)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			conn, err := client.DialContext(ctx, "tcp", target.Addr().String())
			cancel()
			if calls.Load() == 0 {
				t.Fatal("SDK did not call the supplied TCP dialer")
			}
			if !tc.success {
				if err == nil {
					conn.Close()
					t.Fatal("failed TLS identity was accepted")
				}
				if requests.Load() != before {
					t.Fatal("HTTP request reached endpoint before verifying TLS identity")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			payload := []byte("NSS custom TCP socket")
			if _, err := conn.Write(payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("native H2 transfer failed: %v", err)
			}
		})
	}
}

func TestPublicNSSDefaultEngineAndH3(t *testing.T) {
	if transportengine.DefaultNeckoBundle() != "" {
		t.Skip("requires standalone NSS build")
	}
	config := ft.ClientConfig{
		ServerURL:   "https://example.org",
		Credentials: ft.Credentials{Username: "alice", Password: "secret"},
	}
	client, err := ft.NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	status := client.Status()
	client.Close()
	if status.Engine != "mozilla" || status.Transport != "h2-connect" || status.TLSBackend != "nss" {
		t.Fatalf("default SDK transport: %+v", status)
	}
	config.Transport = "h3-post"
	client, err = ft.NewClient(config)
	if neqo.Available {
		if err != nil {
			t.Fatal(err)
		}
		status = client.Status()
		client.Close()
		if status.Engine != "mozilla" || status.TLSBackend != "nss" || status.QUICBackend != "neqo" {
			t.Fatalf("default native H3: %+v", status)
		}
	} else if err == nil {
		client.Close()
		t.Fatal("automatic SDK H3 silently selected Go QUIC without Neqo")
	}
	// Explicit legacy selection remains supported for this migration period.
	config.Engine = "builtin"
	client, err = ft.NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
}
