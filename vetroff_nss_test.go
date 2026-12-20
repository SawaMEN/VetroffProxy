//go:build nss && cgo && linux

package vetroff_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	if !nsstls.SupportsFirefoxProfile(nsstls.Version()) {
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

func TestPublicNSSServeHTTPSContext(t *testing.T) {
	identity, err := tlsidentity.GenerateLocalIdentity("localhost")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, identity.CertificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, identity.PrivateKeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	credentials := ft.Credentials{Username: "alice", Password: "secret"}
	server, err := ft.NewServer(ft.ServerConfig{
		Credentials: credentials, AllowPrivateDestinations: true,
		Cover: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 || r.TLS.ServerName != "localhost" {
				t.Errorf("missing native TLS state: %+v", r.TLS)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = io.WriteString(w, "native cover")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.ServeHTTPSContext(ctx, listener, ft.ServerHTTPSConfig{
			CertificateFile: cert, PrivateKeyFile: key, MaxConnections: 16,
		})
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(6 * time.Second):
			t.Error("SDK NSS server failed to stop")
		}
	}()
	url := "https://" + listener.Addr().String()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(identity.CertificatePEM) {
		t.Fatal("missing test certificate")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13},
		Protocols:       protocols,
	}
	defer transport.CloseIdleConnections()
	probe := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := probe.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "native cover" || response.ProtoMajor != 1 {
		t.Fatalf("native H1 cover: %s %q %v", response.Status, body, err)
	}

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
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	for _, mode := range []string{"h2-connect", "h2-post", "wss", "xhttp-stream-one"} {
		t.Run(mode, func(t *testing.T) {
			client, err := ft.NewClient(ft.ClientConfig{
				Engine: "mozilla", Transport: mode, ServerURL: url, ServerName: "localhost",
				Credentials: credentials, CACertFile: cert, SPKIPin: identity.PinSHA256,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if status := client.Status(); status.TLSBackend != "nss" {
				t.Fatalf("SDK selected a non-native client: %+v", status)
			}
			attempt, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			conn, err := client.DialContext(attempt, "tcp", target.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			payload := []byte("native SDK server")
			if _, err := conn.Write(payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("native SDK echo failed: %v", err)
			}
		})
	}

	// Bad certificate material must fail before accepting any connection.
	invalid, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer invalid.Close()
	if err := server.ServeHTTPSContext(ctx, invalid, ft.ServerHTTPSConfig{CertificateFile: cert, PrivateKeyFile: cert}); err == nil {
		t.Fatal("invalid TLS identity was accepted")
	}
	if _, err := invalid.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("listener was not closed on invalid certificate: %v", err)
	}
}
