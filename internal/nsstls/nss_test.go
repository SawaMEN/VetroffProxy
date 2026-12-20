//go:build nss && cgo && linux

package nsstls

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHandshakeCancellation(t *testing.T) {
	if _, err := NewTransport(&tls.Config{}); err != nil {
		t.Fatal(err)
	}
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
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := wrapConfigWithProfile(ctx, raw, "localhost", &tls.Config{RootCAs: x509.NewCertPool()}, ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("handshake cancellation: %v", err)
	}
}
func TestConcurrentCloseUnblocksRead(t *testing.T) {
	if _, err := NewTransport(&tls.Config{}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	raw, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := wrapConfigWithProfile(ctx, raw, "example.com", &tls.Config{RootCAs: roots}, "")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); var b [1]byte; _, _ = c.Read(b[:]) }()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = c.Close() }()
	}
	wg.Wait()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("NSS Read blocked after close")
	}
	if _, err := c.Write([]byte("closed")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
}
func TestALPNRequired(t *testing.T) {
	transport, err := NewTransport(&tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("HTTP/1 downgrade reached handler") }))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	raw, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if c, err := wrapConfigWithProfile(ctx, raw, "example.com", &tls.Config{RootCAs: roots}, ""); err == nil {
		c.Close()
		t.Fatal("accepted peer without h2 ALPN")
	}
}

var _ net.Conn = (*conn)(nil)
var _ io.Closer = (*conn)(nil)

func TestNilTLSConfigRejectsWithoutPanic(t *testing.T) {
	transport, err := NewTransportWithProfiles(nil, "", "")
	if err == nil || transport != nil {
		t.Fatalf("nil NSS TLS config accepted: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := DialTLSContextWithDialer(ctx, "tcp", "127.0.0.1:1", nil, "", nil)
	if err == nil || conn != nil {
		t.Fatalf("nil NSS dial TLS config accepted: %v", err)
	}
}

func TestNSSHTTP2RejectsIncompatibleALPNAndTLSVersions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config *tls.Config
	}{
		{"http11", &tls.Config{NextProtos: []string{"http/1.1"}}},
		{"mixed", &tls.Config{NextProtos: []string{"h2", "http/1.1"}}},
		{"tls12only", &tls.Config{MaxVersion: tls.VersionTLS12}},
		{"tls14minimum", &tls.Config{MinVersion: tls.VersionTLS13 + 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport, err := NewTransportWithProfiles(tc.config, "", "")
			if err == nil {
				if transport != nil {
					transport.CloseIdleConnections()
				}
				t.Fatal("accepted incompatible NSS HTTP/2 TLS settings")
			}
		})
	}
}
func TestNSSDialRejectsTLS12OnlyBeforeNetworkIO(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := DialTLSContextWithDialer(ctx, "tcp", "127.0.0.1:1",
		&tls.Config{MaxVersion: tls.VersionTLS12}, "", nil)
	if err == nil || conn != nil {
		t.Fatalf("unsupported NSS 1.2-only connection accepted: %v", err)
	}
}

func TestNSSRejectsUnsupportedMutualTLSConfiguration(t *testing.T) {
	configs := []*tls.Config{
		{Certificates: []tls.Certificate{{Certificate: [][]byte{[]byte("test")}}}},
		{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{}, nil
		}},
	}
	for _, config := range configs {
		transport, err := NewTransportWithProfiles(config, "", "")
		if err == nil {
			if transport != nil {
				transport.CloseIdleConnections()
			}
			t.Fatal("NSS accepted ignored client certificate policy")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		conn, err := DialTLSContextWithDialer(ctx, "tcp", "127.0.0.1:1", config, "", nil)
		cancel()
		if err == nil || conn != nil {
			t.Fatal("NSS direct dial accepted unsupported mTLS client certificate")
		}
	}
}

func TestNSSVerifierHonorsTLSConfigTime(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	config := &tls.Config{
		RootCAs: roots,
		Time:    func() time.Time { return server.Certificate().NotBefore.Add(-time.Hour) },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := DialTLSContextWithDialer(ctx, "tcp", server.Listener.Addr().String(), config, "", nil)
	if err == nil || conn != nil {
		if err == nil && conn != nil {
			conn.Close()
		}
		t.Fatalf("NSS trust failure must return nil connection, got conn=%T err=%v", conn, err)
	}
}

func TestNSSOuterDialerRejectsInvalidResultsAndClosesSocket(t *testing.T) {
	for _, name := range []string{"nil", "socket-with-error", "invalid-addresses"} {
		t.Run(name, func(t *testing.T) {
			raw, peer := net.Pipe()
			defer raw.Close()
			defer peer.Close()
			var calls atomic.Int32
			transport, err := NewTransportWithDialer(&tls.Config{}, "", "", func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				switch name {
				case "nil":
					return nil, nil
				case "socket-with-error":
					return raw, errors.New("dial failed")
				default:
					return raw, nil
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			defer transport.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.org/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp, err := transport.RoundTrip(req); err == nil {
				resp.Body.Close()
				t.Fatal("invalid outer socket accepted")
			}
			if calls.Load() == 0 {
				t.Fatal("outer dialer not used")
			}
			if name != "nil" {
				_ = peer.SetReadDeadline(time.Now().Add(time.Second))
				var b [1]byte
				if _, err := peer.Read(b[:]); !errors.Is(err, io.EOF) {
					t.Fatalf("rejected socket not closed: %v", err)
				}
			}
		})
	}
}

func serverTestCertificate(t *testing.T, rsaLeaf bool) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	makeKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	create := func(template, parent *x509.Certificate, public, signing crypto.Signer) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, template, parent, public.Public(), signing)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	rootKey, intermediateKey := makeKey(), makeKey()
	var leafKey crypto.Signer = makeKey()
	if rsaLeaf {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		leafKey = key
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "NSS loopback root " + t.Name()},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	root := create(rootTemplate, rootTemplate, rootKey, rootKey)
	intermediate := create(&x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "NSS loopback intermediate " + t.Name()},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, root, intermediateKey, rootKey)
	leaf := create(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, intermediate, leafKey, intermediateKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &tls.Certificate{Certificate: [][]byte{leaf.Raw, intermediate.Raw}, PrivateKey: leafKey, Leaf: leaf}, roots
}

func TestNSSServerTLS13(t *testing.T) {
	for _, tc := range []struct {
		name      string
		protocols []string
		client    []string
		want      string
	}{
		{"h2", []string{"h2"}, []string{"h2"}, "h2"},
		{"http11", []string{"http/1.1"}, []string{"http/1.1"}, "http/1.1"},
		{"h2-preferred", []string{"h2", "http/1.1"}, []string{"http/1.1", "h2"}, "h2"},
		{"http11-preferred", []string{"http/1.1", "h2"}, []string{"h2", "http/1.1"}, "http/1.1"},
		{"http11-no-alpn", []string{"h2", "http/1.1"}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certificate, roots := serverTestCertificate(t, tc.name == "h2")
			if err := ValidateServerCertificate(certificate); err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				raw, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				secure, err := AcceptTLSContext(ctx, raw, certificate, tc.protocols)
				if err != nil {
					done <- err
					return
				}
				defer secure.Close()
				state := secure.(interface{ ConnectionState() tls.ConnectionState }).ConnectionState()
				if !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != tc.want || state.DidResume || state.CipherSuite == 0 || state.ServerName != "localhost" {
					done <- fmt.Errorf("unexpected NSS server TLS state: %+v", state)
					return
				}
				_ = secure.SetDeadline(time.Now().Add(3 * time.Second))
				var b [4]byte
				if _, err := io.ReadFull(secure, b[:]); err != nil {
					done <- err
					return
				}
				_, err = secure.Write(b[:])
				done <- err
			}()
			// A second independent implementation checks the actual TLS wire,
			// including certificate-chain trust and negotiated ALPN.
			client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), &tls.Config{
				ServerName: "localhost",
				RootCAs:    roots,
				MinVersion: tls.VersionTLS13,
				NextProtos: tc.client,
			})
			if err != nil {
				select {
				case serverErr := <-done:
					t.Fatalf("client: %v; NSS server: %v", err, serverErr)
				default:
					t.Fatal(err)
				}
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			state := client.ConnectionState()
			if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != tc.want || len(state.PeerCertificates) != 2 || len(state.VerifiedChains) == 0 {
				t.Fatalf("unexpected client TLS state: %+v", state)
			}
			if _, err := client.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			var reply [4]byte
			if _, err := io.ReadFull(client, reply[:]); err != nil || string(reply[:]) != "ping" {
				t.Fatalf("NSS server echo: %q, %v", reply, err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestNSSServerRejectsInvalidHandshake(t *testing.T) {
	certificate, roots := serverTestCertificate(t, false)
	for _, tc := range []struct {
		name   string
		maxTLS uint16
		alpn   []string
	}{
		{"tls12", tls.VersionTLS12, []string{"h2"}},
		{"no-alpn", tls.VersionTLS13, nil},
		{"wrong-alpn", tls.VersionTLS13, []string{"http/1.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				raw, err := l.Accept()
				if err != nil {
					done <- err
					return
				}
				secure, err := AcceptTLSContext(ctx, raw, certificate, []string{"h2"})
				if secure != nil {
					secure.Close()
				}
				done <- err
			}()
			client, _ := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", l.Addr().String(), &tls.Config{
				ServerName: "localhost",
				RootCAs:    roots,
				MaxVersion: tc.maxTLS,
				NextProtos: tc.alpn,
			})
			if client != nil {
				client.Close()
			}
			select {
			case err := <-done:
				if err == nil || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected explicit handshake rejection: %v", err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestNSSServerHandshakeCancellation(t *testing.T) {
	certificate, _ := serverTestCertificate(t, false)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	peer, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	raw, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	secure, err := AcceptTLSContext(ctx, raw, certificate, []string{"h2"})
	if secure != nil {
		secure.Close()
	}
	if secure != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("server handshake cancellation: %v", err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := peer.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("server did not close the accepted socket: %v", err)
	}
}

func TestNSSServerMaterialAndALPNValidation(t *testing.T) {
	certificate, _ := serverTestCertificate(t, false)
	bad := *certificate
	bad.PrivateKey = nil
	if _, _, err := serverMaterial(&bad); err == nil {
		t.Fatal("accepted missing private key")
	}
	bad = *certificate
	bad.PrivateKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, _, err := serverMaterial(&bad); err == nil {
		t.Fatal("accepted mismatched private key")
	}
	if err := ValidateServerCertificate(&bad); err == nil {
		t.Fatal("native preflight accepted mismatched private key")
	}
	for _, protocols := range [][]string{nil, {"h3"}, {"h2", "h2"}} {
		if _, err := serverALPN(protocols); err == nil {
			t.Fatalf("accepted invalid ALPN: %v", protocols)
		}
	}
	raw, peer := net.Pipe()
	defer peer.Close()
	if conn, err := AcceptTLSContext(context.Background(), raw, certificate, nil); conn != nil || err == nil {
		t.Fatalf("accepted invalid server options: %v", err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := peer.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("rejected socket not closed: %v", err)
	}
}

func TestNSSNamedServerIdentity(t *testing.T) {
	for _, rsaLeaf := range []bool{false, true} {
		t.Run(fmt.Sprintf("rsa=%v", rsaLeaf), func(t *testing.T) {
			pair, _ := serverTestCertificate(t, rsaLeaf)
			first, err := RegisterServerIdentity(pair)
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			dir := first.dir
			info, err := os.Stat(dir)
			if err != nil || info.Mode().Perm() != 0700 {
				t.Fatalf("private NSS token directory: %v", err)
			}
			if err := probeServerIdentity(first.Nickname()); err != nil {
				t.Fatal(err)
			}
			shared, err := RegisterServerIdentity(pair)
			if err != nil {
				t.Fatal(err)
			}
			defer shared.Close()
			if shared.Nickname() != first.Nickname() {
				t.Fatal("duplicate registration of identical NSS identity")
			}
			for range 2 {
				if err := shared.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := probeServerIdentity(first.Nickname()); err != nil {
				t.Fatalf("shared token retired too early: %v", err)
			}
			var secondPair *tls.Certificate
			t.Run("second-pair", func(t *testing.T) {
				secondPair, _ = serverTestCertificate(t, rsaLeaf)
			})
			if secondPair == nil {
				t.Fatal("second certificate generation failed")
			}
			second, err := RegisterServerIdentity(secondPair)
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			if second.Nickname() == first.Nickname() {
				t.Fatal("named tokens must not collide")
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("temporary NSS token not removed: %v", err)
			}
			if err := probeServerIdentity(first.Nickname()); err == nil {
				t.Fatal("closed NSS token was still accessible")
			}
			if err := probeServerIdentity(second.Nickname()); err != nil {
				t.Fatalf("closing one identity affected another: %v", err)
			}
		})
	}
}
