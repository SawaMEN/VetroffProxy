//go:build nss && cgo && linux

package nsstls

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/reality"
	id "github.com/SawaMEN/VetroffProxy/internal/realityidentity"
)

func requireReality(t *testing.T) {
	t.Helper()
	if !RealityAvailable() {
		if os.Getenv("VETROFF_REQUIRE_REALITY") == "1" {
			t.Fatal("patched NSS required")
		}
		t.Skip("stock NSS")
	}
}
func pair(t *testing.T) (*reality.Client, *reality.Server) {
	t.Helper()
	i, err := id.GenerateIdentity(false)
	if err != nil {
		t.Fatal(err)
	}
	public, err := i.Client(i.ShortIDs[0])
	if err != nil {
		t.Fatal(err)
	}
	c, err := reality.NewClient("test.example", public)
	if err != nil {
		t.Fatal(err)
	}
	s, err := reality.NewServer("test.example", i)
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}

func TestRealityTCP(t *testing.T) {
	client, server := pair(t)
	if !RealityAvailable() {
		if _, err := NewRealityTransport(client, "", "", nil); !errors.Is(err, reality.ErrUnavailable) {
			t.Fatal(err)
		}
		requireReality(t)
	}
	if _, err := NewRealityTransport(client, "", "", nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if bad {
			client, _ = pair(t)
		}
		done := make(chan error, 1)
		go func() {
			raw, err := l.Accept()
			if err != nil {
				done <- err
				return
			}
			conn, err := AcceptRealityContext(ctx, raw, server)
			if err == nil {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, err = conn.Write([]byte("ok"))
			}
			done <- err
		}()
		raw, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c, err := wrapSession(ctx, raw, client.Name(), &tls.Config{NextProtos: []string{"h2"}}, "", nil, "", client)
		if err == nil {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			var data [2]byte
			if _, err = io.ReadFull(c, data[:]); err == nil && string(data[:]) != "ok" {
				t.Fatal("payload")
			}
		}
		serverErr := <-done
		if (err != nil) != bad || (serverErr != nil) != bad {
			t.Fatalf("bad=%t client=%v server=%v", bad, err, serverErr)
		}
	}
}

func TestRealityCancellation(t *testing.T) {
	requireReality(t)
	client, server := pair(t)
	for _, isServer := range []bool{false, true} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		raw, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		peer, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 70*time.Millisecond)
		defer cancel()
		if isServer {
			_, err = AcceptRealityContext(ctx, raw, server)
		} else {
			_, err = WrapRealityStream(ctx, raw, client)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected deadline, got %v", err)
		}
		if _, err := raw.Write([]byte{1}); err == nil {
			t.Fatal("canceled socket still open")
		}
	}
}

func TestRealityNoCredentialsBeforeProof(t *testing.T) {
	requireReality(t)
	client, _ := pair(t)
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	tr, err := NewRealityTransport(client, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("test", "private")
	if resp, err := tr.RoundTrip(req); err == nil {
		resp.Body.Close()
		t.Fatal("ordinary TLS accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("sent a request before authenticating the peer")
	}
}
