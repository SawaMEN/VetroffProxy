package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/testnet"
	"github.com/SawaMEN/VetroffProxy/internal/transportengine"
	"github.com/SawaMEN/VetroffProxy/internal/tunnel"
	"github.com/quic-go/quic-go/http3"
)

func operationPair(t *testing.T, certPath, keyPath string, serial int64) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// NSS identifies certificates by issuer and serial. Keep the requested
	// serial for reload assertions, but give each self-signed fixture a unique
	// issuer so independently generated test keys cannot collide in the cache.
	issuer, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Vetroff test " + issuer.Text(16)}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, cert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestServerCertificateReloadAndShutdownH2H3(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(operationPair(t, cert, key, 1))
	store, err := newServerCertificateStore(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	tcp, udp, err := testnet.ListenPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = tcp.Close()
		_ = udp.Close()
	})
	heldClosed := make(chan struct{}, 3)
	handler := &tunnel.Server{Cover: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 && (r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 || r.TLS.ServerName != "localhost") {
			t.Errorf("missing TCP TLS request state for %s: %+v", r.Proto, r.TLS)
		}
		if r.ProtoMajor == 3 && (r.TLS == nil || r.TLS.NegotiatedProtocol != "h3" || !r.TLS.HandshakeComplete ||
			r.TLS.CipherSuite == 0 || r.TLS.Version != tls.VersionTLS13 || r.RemoteAddr == "") {
			t.Errorf("missing H3 transport state: %+v", r.TLS)
		}
		w.Write([]byte("operational"))
		if r.URL.Path == "/hold" {
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			heldClosed <- struct{}{}
		}
	})}
	server := &http.Server{Handler: handler, TLSConfig: serverTLS(store.Get), ReadHeaderTimeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveListeners(ctx, server, handler, tcp, udp, 16, nil) }()
	h1Protocols := new(http.Protocols)
	h1Protocols.SetHTTP1(true)
	// Each request uses a fresh transport, disabling resumption and connection
	// reuse so the check proves the certificate used by a new TLS handshake.
	probe := func(mode string, want int64) {
		t.Helper()
		config := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13}
		var transport http.RoundTripper
		if mode == "h3" {
			tr := &http3.Transport{TLSClientConfig: config}
			defer tr.Close()
			transport = tr
		} else {
			tr := &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: mode == "h2"}
			if mode == "h1" {
				tr.Protocols = h1Protocols
			}
			defer tr.CloseIdleConnections()
			transport = tr
		}
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		response, err := client.Get("https://" + tcp.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || string(body) != "operational" || response.TLS.PeerCertificates[0].SerialNumber.Int64() != want {
			t.Fatalf("%s certificate/body mismatch: %v", mode, err)
		}
		if mode == "h1" && response.ProtoMajor != 1 || mode == "h2" && response.ProtoMajor != 2 || mode == "h3" && response.ProtoMajor != 3 {
			t.Fatalf("unexpected protocol %s", response.Proto)
		}
	}
	for _, mode := range []string{"h1", "h2", "h3"} {
		probe(mode, 1)
	}
	roots.AppendCertsFromPEM(operationPair(t, cert, key, 2))
	if err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"h1", "h2", "h3"} {
		probe(mode, 2)
	}
	os.WriteFile(key, []byte("broken"), 0600)
	if err := store.Reload(); err == nil {
		t.Fatal("broken renewal accepted")
	}
	for _, mode := range []string{"h1", "h2", "h3"} {
		probe(mode, 2)
	}
	// Leave one real request open on each carrier while stopping the server.
	h1 := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}, Protocols: h1Protocols}
	defer h1.CloseIdleConnections()
	h2 := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}, ForceAttemptHTTP2: true}
	defer h2.CloseIdleConnections()
	h3 := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}}
	defer h3.Close()
	for _, transport := range []http.RoundTripper{h1, h2, h3} {
		client := &http.Client{Transport: transport, Timeout: 6 * time.Second}
		response, err := client.Get("https://" + tcp.Addr().String() + "/hold")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
	}
	cancel()
	for range 3 {
		select {
		case <-heldClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("active request survived server cancellation")
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("server failed to stop")
	}
	// Successful rebinding proves both listeners were released.
	freshTCP, err := net.Listen("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	freshTCP.Close()
	freshUDP, err := net.ListenPacket("udp", udp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	freshUDP.Close()
}

// Exercise the actual CLI listener with native TLS on both ends, rather than
// using a Go httptest TLS server for an NSS client.
func TestMozillaServerNativeCarriers(t *testing.T) {
	if !buildinfo.NSSAvailable {
		t.Skip("requires native NSS")
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	operationPair(t, cert, key, 1)
	store, err := newServerCertificateStore(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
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
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	handler := &tunnel.Server{Username: "alice", Password: "secret", AllowPrivate: true, EnableUDP: true}
	server := &http.Server{Handler: handler, TLSConfig: serverTLS(store.Get), ReadHeaderTimeout: time.Second, IdleTimeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	modes := []string{"h2-connect", "h2-post", "wss", "xhttp-stream-one", "xhttp-stream-up", "xhttp-packet-up"}
	var udp net.PacketConn
	if neqo.Available {
		udp, err = net.ListenPacket("udp4", listener.Addr().String())
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		modes = append(modes, "h3-post", "h3-connect")
	}
	go func() { done <- serveListeners(ctx, server, handler, listener, udp, 32, nil) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(6 * time.Second):
			t.Error("native server failed to stop")
		}
	}()
	echo := func(t *testing.T, mode, profile string) {
		client, err := tunnel.NewClient("https://"+listener.Addr().String(), "alice", "secret", cert)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if profile == "" {
			err = client.ConfigureMozillaProfiles(mode, "localhost", "", tunnel.MozillaProfiles{}, false, 0)
		} else {
			plan, resolveErr := transportengine.Resolve(transportengine.Config{BrowserProfile: profile, Transport: mode, H3Fallback: "none"})
			if resolveErr != nil {
				t.Fatal(resolveErr)
			}
			err = plan.Apply(client, "localhost", "")
		}
		if err != nil {
			t.Fatal(err)
		}
		client.ConnectTimeout = 5 * time.Second
		attempt, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		conn, err := client.DialContext(attempt, "tcp", target.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		payload := bytes.Repeat([]byte("native TLS carrier echo "), 1024)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("native echo: %d bytes, %v", len(got), err)
		}
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) { echo(t, mode, "") })
		if mode != "wss" && nsstls.SupportsFirefoxProfile(buildinfo.Current().NSSVersion) {
			t.Run("firefox-162/"+mode, func(t *testing.T) { echo(t, mode, transportengine.BrowserFirefox162) })
		}
	}
	t.Run("udp-over-h2", func(t *testing.T) {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		go func() {
			_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
			var b [1024]byte
			n, addr, err := udp.ReadFrom(b[:])
			if err == nil {
				_, _ = udp.WriteTo(b[:n], addr)
			}
		}()
		client, err := tunnel.NewClient("https://"+listener.Addr().String(), "alice", "secret", cert)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if err := client.ConfigureMozillaProfiles("h2-connect", "localhost", "", tunnel.MozillaProfiles{}, false, 0); err != nil {
			t.Fatal(err)
		}
		client.EnableUDP = true
		attempt, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		payload := []byte("NSS UDP echo")
		reply, err := client.ExchangeUDP(attempt, tunnel.Datagram{Address: udp.LocalAddr().String(), Payload: payload})
		if err != nil || !bytes.Equal(reply.Payload, payload) {
			t.Fatalf("UDP echo: %v", err)
		}
	})
}

type observedTCPListener struct {
	net.Listener
	accepted chan struct{}
}

func (l *observedTCPListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted <- struct{}{}
	}
	return c, err
}

func TestMozillaServerLimitsIncompleteHandshakes(t *testing.T) {
	if !buildinfo.NSSAvailable {
		t.Skip("requires native NSS")
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	operationPair(t, cert, key, 1)
	store, err := newServerCertificateStore(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	observed := &observedTCPListener{Listener: listener, accepted: make(chan struct{}, 2)}
	handler := &tunnel.Server{}
	server := &http.Server{Handler: handler, TLSConfig: serverTLS(store.Get)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveListeners(ctx, server, handler, observed, nil, 1, nil) }()
	open := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	first := open()
	select {
	case <-observed.accepted:
	case <-time.After(time.Second):
		t.Fatal("first socket was not accepted")
	}
	second := open()
	select {
	case <-observed.accepted:
		t.Fatal("incomplete handshake exceeded the acceptance limit")
	case <-time.After(100 * time.Millisecond):
	}
	_ = first.Close()
	select {
	case <-observed.accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("failed handshake did not release its socket slot")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("incomplete handshake blocked shutdown")
	}
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := second.Read(b[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("incomplete socket remained open: %v", err)
	}
}
