//go:build neqo && cgo && linux && amd64

package neqo

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func testServer(t *testing.T, handler http.Handler) (string, *tls.Config) {
	return testServerQUIC(t, handler, nil)
}
func testServerQUIC(t *testing.T, handler http.Handler, config *quic.Config) (string, *tls.Config) {
	t.Helper()
	tcp := httptest.NewUnstartedServer(handler)
	tcp.EnableHTTP2 = true
	tcp.StartTLS()
	t.Cleanup(tcp.Close)
	addr := strings.TrimPrefix(tcp.URL, "https://")
	socket, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: tcp.TLS.Certificates, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}, QUICConfig: config}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(socket) }()
	t.Cleanup(func() { server.Close(); socket.Close(); <-done })
	roots := x509.NewCertPool()
	roots.AddCert(tcp.Certificate())
	return tcp.URL, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
}

type flushing struct{ http.ResponseWriter }

func (w flushing) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err == nil {
		err = http.NewResponseController(w.ResponseWriter).Flush()
	}
	return n, err
}
func TestIndependentH3EchoReuseAndColdHandshake(t *testing.T) {
	var mu sync.Mutex
	peers := make(map[string]bool)
	var calls atomic.Int64
	raw, cfg := testServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.Header.Get("Proxy-Authorization") != "Basic test-only" {
			t.Error("incorrect verified H3 request")
		}
		calls.Add(1)
		mu.Lock()
		peers[r.RemoteAddr] = true
		mu.Unlock()
		w.WriteHeader(200)
		_ = http.NewResponseController(w).Flush()
		_, _ = io.Copy(flushing{w}, r.Body)
	}))
	client, err := NewTransport(Config{TLS: cfg, HandshakeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for round := range 3 {
		if round == 2 {
			client.CloseIdleConnections()
		}
		payload := make([]byte, 512<<10)
		for i := range payload {
			payload[i] = byte((i*19 + i/32768) % 251)
		}
		req, _ := http.NewRequest("POST", raw+"/echo", bytes.NewReader(payload))
		req.Header.Set("Proxy-Authorization", "Basic test-only")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		req = req.WithContext(ctx)
		resp, err := client.RoundTrip(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		if err != nil || !bytes.Equal(got, payload) || resp.ProtoMajor != 3 || resp.TLS == nil || resp.TLS.CipherSuite == 0 || !resp.TLS.HandshakeComplete {
			t.Fatalf("echo %d: length=%d %v", round, len(got), err)
		}
	}
	mu.Lock()
	count := len(peers)
	mu.Unlock()
	if count != 2 || calls.Load() != 3 {
		t.Fatal("connection reuse/cold handshake", count, calls.Load())
	}
}
func TestTrustBeforeCredentials(t *testing.T) {
	var received atomic.Int64
	raw, cfg := testServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1); w.WriteHeader(200) }))
	for _, name := range []string{"CA", "SNI", "pin"} {
		t.Run(name, func(t *testing.T) {
			config := cfg.Clone()
			switch name {
			case "CA":
				config.RootCAs = x509.NewCertPool()
			case "SNI":
				config.ServerName = "wrong.example"
			case "pin":
				policy, _ := tlsidentity.Normalize("", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
				policy.Apply(config)
			}
			client, err := NewTransport(Config{TLS: config, HandshakeTimeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			req, _ := http.NewRequest("GET", raw, nil)
			req.Header.Set("Proxy-Authorization", "must-not-be-sent")
			_, err = client.RoundTrip(req)
			if err == nil {
				t.Fatal("bad trust accepted")
			}
			var unreachable *ReachabilityError
			if errors.As(err, &unreachable) {
				t.Fatal("trust failure classified as network fallback")
			}
			if received.Load() != 0 {
				t.Fatal("credentials preceded trust verification")
			}
		})
	}
}
func TestConcurrentDuplexAndCancellation(t *testing.T) {
	blocked := make(chan struct{}, 1)
	raw, cfg := testServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_ = http.NewResponseController(w).Flush()
		if r.URL.Path == "/wait" {
			blocked <- struct{}{}
			<-r.Context().Done()
			return
		}
		_, _ = io.Copy(flushing{w}, r.Body)
	}))
	client, err := NewTransport(Config{TLS: cfg, HandshakeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	var wg sync.WaitGroup
	for seed := range 4 {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			payload := bytes.Repeat([]byte{byte(seed), 17, 31}, 64<<10)
			req, _ := http.NewRequestWithContext(ctx, "POST", raw+"/echo", reader)
			done := make(chan error, 1)
			go func() { _, err := writer.Write(payload); writer.CloseWithError(err); done <- err }()
			resp, err := client.RoundTrip(req)
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || !bytes.Equal(payload, got) {
				t.Error("concurrent echo", len(got), err)
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", raw+"/wait", nil)
	resp, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	<-blocked
	done := make(chan error, 1)
	go func() { _, err := resp.Body.Read(make([]byte, 32)); done <- err }()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled read succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled read retained its borrowed buffer")
	}
	resp.Body.Close()
	req, _ = http.NewRequest("GET", raw+"/echo", nil)
	resp, err = client.RoundTrip(req)
	if err != nil {
		t.Fatal("cancel poisoned shared connection", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}
func TestBlockedUDPBoundedProbe(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	// Keep the port open and deliberately discard every Initial, avoiding a
	// fast ICMP refusal so the configured timeout is actually exercised.
	go func() {
		p := make([]byte, 2048)
		for {
			if _, _, err := udp.ReadFrom(p); err != nil {
				return
			}
		}
	}()
	client, err := NewTransport(Config{TLS: &tls.Config{}, HandshakeTimeout: 150 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	u, _ := url.Parse("https://" + udp.LocalAddr().String())
	started := time.Now()
	err = client.Probe(context.Background(), u)
	var unreachable *ReachabilityError
	if !errors.As(err, &unreachable) || time.Since(started) > time.Second {
		t.Fatal("blocked UDP budget", err, time.Since(started))
	}
}

func TestALPNFailureIsTerminal(t *testing.T) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: fixture.TLS.Certificates, NextProtos: []string{"not-h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	client, err := NewTransport(Config{TLS: &tls.Config{RootCAs: roots}, HandshakeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	u, _ := url.Parse("https://" + listener.Addr().String())
	err = client.Probe(context.Background(), u)
	var unreachable *ReachabilityError
	if err == nil || errors.As(err, &unreachable) {
		t.Fatal("ALPN failure allowed network downgrade", err)
	}
}

type closeNotice struct {
	io.ReadCloser
	once     sync.Once
	closed   chan struct{}
	readOnce sync.Once
	reading  chan struct{}
}

func (b *closeNotice) Read(p []byte) (int, error) {
	b.readOnce.Do(func() { close(b.reading) })
	return b.ReadCloser.Read(p)
}
func (b *closeNotice) Close() error {
	b.once.Do(func() { b.ReadCloser.Close(); close(b.closed) })
	return nil
}
func TestPeerResetClosesIdleUpload(t *testing.T) {
	reset := make(chan struct{})
	raw, cfg := testServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_ = http.NewResponseController(w).Flush()
		<-reset
		panic(http.ErrAbortHandler)
	}))
	client, err := NewTransport(Config{TLS: cfg, HandshakeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	reader, writer := io.Pipe()
	defer writer.Close()
	body := &closeNotice{ReadCloser: reader, closed: make(chan struct{}), reading: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", raw, body)
	resp, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	<-body.reading
	close(reset)
	select {
	case <-body.closed:
	case <-time.After(time.Second):
		t.Fatal("peer reset retained a blocked request-body reader")
	}
	_, err = resp.Body.Read(make([]byte, 1))
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatal("peer reset was hidden as successful EOF", err)
	}
	var resetCode StreamResetError
	if !errors.As(err, &resetCode) || !RetryableReset(err) {
		t.Fatalf("peer reset lost its retryable HTTP/3 error code: %v", err)
	}
}

func TestPeerResetWhileReadIsInFlight(t *testing.T) {
	for _, mode := range []string{"removed", "connection-done", "normal-close", "caller-cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://test.example", nil)
			if err != nil {
				t.Fatal(err)
			}
			conn := &connection{commands: make(chan command), done: make(chan struct{})}
			s := &stream{req: req, conn: conn, closed: make(chan struct{})}
			if mode == "caller-cancel" {
				s.terminalError = StreamResetError(0x10c)
				cancel()
				if _, err := s.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
					t.Fatalf("caller cancellation was lost: %v", err)
				}
				return
			}
			read := make(chan error, 1)
			go func() {
				_, err := s.Read(make([]byte, 1))
				read <- err
			}()
			// Pause after the read checked s.closed, before the actor replies.
			var cmd command
			select {
			case cmd = <-conn.commands:
			case <-ctx.Done():
				t.Fatal("read was never dispatched")
			}
			const reset = StreamResetError(0x10c)
			if mode != "normal-close" {
				s.errorMu.Lock()
				s.terminalError = reset
				s.errorMu.Unlock()
			}
			if mode == "connection-done" {
				close(conn.done)
			} else {
				cmd.reply <- result{err: errClosed}
			}
			select {
			case err := <-read:
				if mode == "normal-close" {
					if err != errClosed || RetryableReset(err) {
						t.Fatalf("local close became a reset: %v", err)
					}
				} else if err != reset || !RetryableReset(err) {
					t.Fatalf("lost peer reset: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("read hung after stream removal")
			}
		})
	}
}

func TestMalformedResponseDoesNotWaitForContext(t *testing.T) {
	raw, cfg := testServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Content-Length"] = []string{"3", "4"}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("abc"))
	}))
	client, err := NewTransport(Config{TLS: cfg, HandshakeTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", raw, nil)
	resp, err := client.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || ctx.Err() != nil {
		t.Fatal("malformed headers succeeded or hung until context expired", err)
	}
}

func TestFinalH3ReadDeliversBytesBeforeEOF(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	owner := &transport{}
	c := &connection{owner: owner, ctx: ctx, commands: make(chan command),
		done: make(chan struct{}), active: 1}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.org/", nil)
	s := &stream{conn: c, req: req, closed: make(chan struct{}),
		uploadDone: make(chan struct{})}
	close(s.uploadDone)
	done := make(chan struct{})
	go func() {
		defer close(done)
		readCount := 0
		for {
			select {
			case cmd := <-c.commands:
				switch cmd.kind {
				case 'r':
					readCount++
					if readCount == 1 {
						copy(cmd.data, "last")
						cmd.reply <- result{n: 4, fin: true}
					} else {
						cmd.reply <- result{fin: true}
					}
				case 'x':
					cmd.reply <- result{}
					return
				default:
					cmd.reply <- result{err: errProtocol}
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	var buffer [8]byte
	n, err := s.Read(buffer[:])
	if err != nil || n != 4 || string(buffer[:n]) != "last" {
		t.Fatalf("lost final bytes, got %q n=%d err=%v", buffer[:n], n, err)
	}
	n, err = s.Read(buffer[:])
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after final bytes, got n=%d err=%v", n, err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("final EOF did not release the stream")
	}
	if c.active != 0 {
		t.Fatalf("Neqo active request leaked on EOF: %d", c.active)
	}
}

// nativeServerEcho exercises the real Neqo server and client ABI over UDP.
// It deliberately implements only a bounded test echo, not a production HTTP
// handler, and never listens on an externally reachable address.
func nativeServerEcho(ctx context.Context, socket *net.UDPConn, nickname string, ready chan<- error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	e, err := newServerEngine(nickname, socket.LocalAddr().String(), 4)
	ready <- err
	if err != nil {
		return err
	}
	defer e.close()
	defer e.shutdown()
	type echo struct {
		pending []byte
		fin     bool
	}
	streams := make(map[uint64]*echo)
	seen := make(map[uint64]bool)
	packet, meta := make([]byte, 65535), make([]byte, maxHeaders)
	for ctx.Err() == nil {
		progress := false
		var wait uint64
		for range 64 {
			n, remote, _, delay, err := e.output(packet)
			if err != nil {
				return fmt.Errorf("server output: %w", err)
			}
			wait = delay
			if n == 0 {
				break
			}
			if _, err := socket.WriteToUDPAddrPort(packet[:n], remote); err != nil {
				return err
			}
			progress = true
		}
		for range 64 {
			kind, id, fin, n, err := e.event(meta)
			if err != nil {
				return fmt.Errorf("server event: %w", err)
			}
			if kind == 0 {
				break
			}
			progress = true
			switch kind {
			case 1:
				if id == 0 || seen[id] || len(seen) >= 16 {
					return errors.New("server repeated or exceeded stream IDs")
				}
				seen[id] = true
				peer, state, headers, err := e.request(meta[:n])
				if err != nil || !peer.Addr().IsLoopback() || state.CipherSuite == 0 || e.count() > 4 {
					return errors.New("invalid request transport metadata")
				}
				fields, err := takeFields(headers)
				if err != nil || len(fields)%2 != 0 {
					return errors.New("invalid request headers event")
				}
				var method string
				for i := 0; i < len(fields); i += 2 {
					if string(fields[i]) == ":method" {
						method = string(fields[i+1])
					}
				}
				if method != "POST" && method != "CONNECT" {
					e.reset(id)
					continue
				}
				response, err := serverResponseMetadata(http.StatusOK, http.Header{"Content-Type": {"application/octet-stream"}})
				if err != nil {
					return err
				}
				if err := e.headers(id, response); err != nil {
					return fmt.Errorf("server headers: %w", err)
				}
				streams[id] = &echo{fin: fin}
			case 2:
				if n != 0 || fin {
					return errors.New("readiness event unexpectedly buffered request data")
				}
				s := streams[id]
				for s != nil && !s.fin {
					n, end, err := e.read(id, meta[:chunkSize])
					if err != nil || len(s.pending)+n > 256<<10 {
						return errors.New("invalid or oversized request data")
					}
					s.pending = append(s.pending, meta[:n]...)
					s.fin = end
					if n == 0 {
						break
					}
				}
			case 3:
				// send below; a writable event never owns application bytes.
			case 4:
				delete(streams, id)
			default:
				return errors.New("unknown server event")
			}
		}
		for id, s := range streams {
			if len(s.pending) > 0 {
				n, err := e.send(id, s.pending[:min(len(s.pending), chunkSize)])
				if err != nil {
					return fmt.Errorf("server send: %w", err)
				}
				s.pending = s.pending[n:]
				progress = progress || n != 0
			}
			if s.fin && len(s.pending) == 0 {
				if err := e.fin(id); err != nil {
					return fmt.Errorf("server FIN: %w", err)
				}
				delete(streams, id)
				progress = true
			}
		}
		if progress {
			continue
		}
		// The separate HTTP handler test exercises wildcard packet routing.
		delay := min(10*time.Millisecond, time.Duration(wait))
		if delay <= 0 {
			delay = time.Millisecond
		}
		if err := socket.SetReadDeadline(time.Now().Add(delay)); err != nil {
			return err
		}
		n, remote, err := socket.ReadFromUDPAddrPort(packet)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		if n > 0 {
			if err := e.input(remote, socket.LocalAddr().(*net.UDPAddr).AddrPort(), packet[:n]); err != nil {
				return fmt.Errorf("server input: %w", err)
			}
		}
	}
	return nil
}

func TestNeqoNativeServerLoopback(t *testing.T) {
	material, err := tlsidentity.GenerateLocalIdentity("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(material.CertificatePEM, material.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := nsstls.RegisterServerIdentity(&pair)
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Close()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	ready, done := make(chan error, 1), make(chan error, 1)
	go func() { done <- nativeServerEcho(ctx, socket, identity.Nickname(), ready) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("native server actor did not stop")
			_ = socket.Close()
			<-done
		}
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(material.CertificatePEM) {
		t.Fatal("missing server trust fixture")
	}
	// Separate client transports produce separate QUIC connections whose raw
	// HTTP stream IDs start at zero. Both must be routed independently.
	var clients [2]Transport
	for i := range clients {
		clients[i], err = NewTransport(Config{
			TLS: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, HandshakeTimeout: 3 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer clients[i].CloseIdleConnections()
	}
	base := "https://" + socket.LocalAddr().String()
	var workers sync.WaitGroup
	for i, client := range clients {
		workers.Go(func() {
			for _, method := range []string{"POST", "CONNECT"} {
				payload := bytes.Repeat([]byte{byte(i + 1), 0x7f, 0x00, 0x55}, 24<<10)
				req, err := http.NewRequestWithContext(ctx, method, base+"/echo", bytes.NewReader(payload))
				if err != nil {
					t.Error(err)
					return
				}
				if method == "CONNECT" {
					req.Host = "127.0.0.1:12345"
					req.ContentLength = -1
				}
				resp, err := client.RoundTrip(req)
				if err != nil {
					t.Errorf("native %s: %v", method, err)
					return
				}
				got, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || resp.ProtoMajor != 3 || resp.TLS == nil ||
					resp.TLS.Version != tls.VersionTLS13 || !bytes.Equal(got, payload) {
					t.Errorf("native %s echo: status=%d bytes=%d err=%v", method, resp.StatusCode, len(got), err)
					return
				}
			}
		})
	}
	workers.Wait()
}

// Drive real address validation, then withhold the remaining handshake
// packets. A second valid Retry token cannot allocate a second TLS session.
func TestNeqoServerIncompleteAdmission(t *testing.T) {
	material, err := tlsidentity.GenerateLocalIdentity("localhost")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(material.CertificatePEM, material.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := nsstls.RegisterServerIdentity(&pair)
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Close()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	local := netip.MustParseAddrPort("127.0.0.1:8000")
	server, err := newServerEngine(identity.Nickname(), local.String(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	packet := make([]byte, 65535)
	for _, addr := range []string{"127.0.0.1:9001", "127.0.0.1:9002"} {
		peer := netip.MustParseAddrPort(addr)
		client, err := newEngine(putFields("localhost", addr, local.String()))
		if err != nil {
			t.Fatal(err)
		}
		defer client.close()
		retried, afterRetry := false, false
		for range 16 {
			n, wait, err := client.output(packet)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				time.Sleep(min(time.Millisecond, time.Duration(wait)))
				continue
			}
			if err := server.input(peer, local, packet[:n]); err != nil {
				t.Fatal(err)
			}
			n, dest, _, _, err := server.output(packet)
			if err != nil {
				t.Fatal(err)
			}
			if retried {
				afterRetry = true
				break
			}
			if n > 0 && dest == peer {
				if err := client.input(packet[:n]); err != nil {
					t.Fatal(err)
				}
				retried = true
			}
		}
		if !afterRetry || server.count() != 1 || !server.usesIdentity(identity.Nickname()) {
			t.Fatalf("admission after %s: retry=%v sent=%v connections=%d", addr, retried, afterRetry, server.count())
		}
	}
}

// A stalled request must not keep consuming flow credit or block a separate
// stream. Bind all IPv4 interfaces but send only to loopback.
func TestNeqoServerPullIsolation(t *testing.T) {
	material, err := tlsidentity.GenerateLocalIdentity("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(material.CertificatePEM, material.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	done := make(chan error, 1)
	entered, release := make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !peer.Addr().IsLoopback() || r.TLS == nil || r.TLS.CipherSuite == 0 || r.ProtoMajor != 3 {
			t.Error("missing verified HTTP/3 peer")
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		if r.URL.Path == "/hold" {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = io.Copy(w, r.Body)
	})
	go func() {
		done <- ServeHTTP3(ctx, socket, &tls.Config{Certificates: []tls.Certificate{pair}}, 1, "cubic-hystart", handler)
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("HTTP/3 server did not stop")
		}
	}()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(material.CertificatePEM)
	client, err := NewTransport(Config{TLS: &tls.Config{RootCAs: roots}, HandshakeTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	base := fmt.Sprintf("https://127.0.0.1:%d", socket.LocalAddr().(*net.UDPAddr).Port)
	post := func(path string, body io.Reader) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, body)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	reader, writer := io.Pipe()
	defer writer.Close()
	held := post("/hold", reader)
	defer held.Body.Close()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	payload := bytes.Repeat([]byte("abcd"), 1<<20)
	uploaded := make(chan error, 1)
	go func() {
		_, err := writer.Write(payload)
		_ = writer.Close()
		uploaded <- err
	}()
	other := post("/echo", strings.NewReader("alive"))
	got, err := io.ReadAll(other.Body)
	_ = other.Body.Close()
	if err != nil || string(got) != "alive" {
		t.Fatalf("parallel stream: %q, %v", got, err)
	}
	select {
	case err := <-uploaded:
		t.Fatalf("unread upload drained into memory: %v", err)
	default:
	}
	close(release)
	got, err = io.ReadAll(held.Body)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resumed upload: bytes=%d error=%v", len(got), err)
	}
	if err := <-uploaded; err != nil {
		t.Fatal(err)
	}
}

func TestRealityQUICTrustBeforeCredentials(t *testing.T) {
	if !nsstls.RealityQUICAvailable() {
		if os.Getenv("VETROFF_REQUIRE_REALITY") == "1" {
			t.Fatal("missing REALITY QUIC hook")
		}
		t.Skip("requires patched NSS")
	}
	makePair := func() (*reality.Client, *reality.Server) {
		dir := filepath.Join(t.TempDir(), "identity")
		if err := reality.Generate(dir, "test.example"); err != nil {
			t.Fatal(err)
		}
		client, err := reality.LoadClient(filepath.Join(dir, "client.json"))
		if err != nil {
			t.Fatal(err)
		}
		server, err := reality.LoadServer(filepath.Join(dir, "server.json"))
		if err != nil {
			t.Fatal(err)
		}
		return client, server
	}
	client, server := makePair()
	wrong, _ := makePair()
	var calls atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.ProtoMajor != 3 || r.Header.Get("Proxy-Authorization") != "Basic test-only" {
			t.Error("unexpected request")
		}
		w.WriteHeader(200)
		_, _ = io.Copy(w, r.Body)
	})
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- ServeRealityHTTP3(ctx, socket, server, 8, "newreno-search", handler) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("server stopped: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server shutdown")
		}
	}()
	url := "https://" + socket.LocalAddr().String()
	request := func(tr Transport, addr string, valid bool) {
		defer tr.CloseIdleConnections()
		reqCtx, stop := context.WithTimeout(ctx, 4*time.Second)
		defer stop()
		req, err := http.NewRequestWithContext(reqCtx, "POST", addr+"/", strings.NewReader("ping"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Proxy-Authorization", "Basic test-only")
		res, err := tr.RoundTrip(req)
		if err != nil {
			if valid {
				t.Fatal(err)
			}
			return
		}
		defer res.Body.Close()
		if !valid {
			t.Fatal("accepted unauthenticated peer")
		}
		b, err := io.ReadAll(res.Body)
		if err != nil || string(b) != "ping" || res.ProtoMajor != 3 || res.TLS == nil || res.TLS.DidResume || res.TLS.NegotiatedProtocol != "h3" {
			t.Fatal("bad H3 response", err)
		}
	}
	newClient := func(id *reality.Client) Transport {
		tr, err := NewRealityTransport(id, 2*time.Second, nsstls.Firefox162, "cubic-search", nil)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	request(newClient(client), url, true)
	request(newClient(wrong), url, false)
	ordinary, err := NewTransport(Config{TLS: &tls.Config{ServerName: client.Name()}, HandshakeTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	request(ordinary, url, false)
	other, _ := testServer(t, handler)
	request(newClient(client), other, false)
	if calls.Load() != 1 {
		t.Fatal("credentials crossed authentication boundary")
	}
	request(newClient(client), url, true)
}
