package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/quic-go/quic-go/http3"
)

// Reserve TCP and UDP together. Until startH3 runs, the UDP socket silently
// drops traffic without ICMP errors. No external servers are involved.
func goH3Fixture(t *testing.T, mode string, fallback bool, handler http.Handler) (*Client, func()) {
	t.Helper()
	endpoint, udp := pairedNativeEndpoint(t, handler)
	endpoint.EnableHTTP2 = true
	endpoint.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	c, err := NewClient(endpoint.URL, "alice", "secret", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	c.tlsConfig.RootCAs.AddCert(endpoint.Certificate())
	c.ConnectTimeout = 3 * time.Second
	if err := c.SetTLSBackend("go"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetServerIdentity("", tlsidentity.Pin(endpoint.Certificate())); err != nil {
		t.Fatal(err)
	}
	if err := c.SetTransport(mode); err != nil {
		t.Fatal(err)
	}
	if err := c.SetQUICBackend("quic-go", fallback, 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	return c, func() {
		h3 := &http3.Server{Handler: handler, TLSConfig: endpoint.TLS.Clone()}
		done := make(chan struct{})
		go func() { defer close(done); _ = h3.Serve(udp) }()
		t.Cleanup(func() { _ = h3.Close(); _ = udp.Close(); <-done })
	}
}

func TestGoH3FallbackBlockedUDPThenRecovery(t *testing.T) {
	for _, mode := range []string{"h3-connect", "h3-post"} {
		t.Run(mode, func(t *testing.T) {
			var h2, h3, dials atomic.Int32
			target := testDestination(t, func(conn net.Conn) { dials.Add(1); _, _ = io.Copy(conn, conn) })
			server := &Server{Username: "alice", Password: "secret", AllowPrivate: true, RequireProtocolNegotiation: true}
			c, startH3 := goH3Fixture(t, mode, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor == 2 {
					h2.Add(1)
				} else {
					h3.Add(1)
				}
				if (mode == "h3-connect" && r.Method != http.MethodConnect) || (mode == "h3-post" && r.Method != http.MethodPost) {
					t.Errorf("carrier changed method to %s", r.Method)
				}
				server.ServeHTTP(w, r)
			}))
			c.RequireProtocolNegotiation = true
			exchange := func() net.Conn {
				t.Helper()
				conn, err := c.DialContext(context.Background(), "tcp", target)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				echoGoH3(t, conn)
				return conn
			}
			old := exchange()
			startH3()
			_ = exchange().Close() // cached fallback, even though H3 is now available
			if s := c.TransportStatus(); s.LastReason != "cooldown" || s.H3Unreachable != 1 || s.H2Selected != 2 {
				t.Fatalf("unexpected cooldown: %+v", s)
			}
			c.NotifyNetworkChange()
			active := exchange()
			_ = exchange().Close()
			c.NotifyNetworkChange()
			echoGoH3(t, old)
			echoGoH3(t, active)
			if h2.Load() != 2 || h3.Load() != 2 || dials.Load() != 4 {
				t.Fatalf("unexpected submissions: H2=%d H3=%d targets=%d", h2.Load(), h3.Load(), dials.Load())
			}
			if s := c.TransportStatus(); s.H3Selected != 2 || s.H3Reachable != 1 || s.ActiveProbes != 0 {
				t.Fatalf("H3 not restored: %+v", s)
			}
		})
	}
}

func echoGoH3(t *testing.T, conn net.Conn) {
	t.Helper()
	payload := []byte{0, 0xff, 0x7f, 0, 'x'}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil || !bytes.Equal(payload, buf) {
		t.Fatalf("echo failed: %x %v", buf, err)
	}
}

func TestGoH3FallbackRejectedOrCanceled(t *testing.T) {
	for _, name := range []string{"disabled", "cancel", "pin", "http", "deadline-after-dispatch"} {
		t.Run(name, func(t *testing.T) {
			var h2, h3 atomic.Int32
			c, startH3 := goH3Fixture(t, "h3-post", name != "disabled", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor == 2 {
					h2.Add(1)
				} else {
					h3.Add(1)
				}
				if name == "deadline-after-dispatch" {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(http.StatusForbidden)
			}))
			ctx := context.Background()
			var expected int32
			switch name {
			case "pin":
				if err := c.SetServerIdentity("", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); err != nil {
					t.Fatal(err)
				}
				startH3()
			case "http", "deadline-after-dispatch":
				expected = 1
				c.ConnectTimeout = time.Second
				startH3()
			case "cancel":
				call, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
				defer cancel()
				ctx = call
			}
			stream, err := c.openTunnel(ctx, "destination.invalid:443")
			if err == nil {
				stream.close()
				t.Fatal("request unexpectedly succeeded")
			}
			if h2.Load() != 0 || h3.Load() != expected {
				t.Fatalf("unexpected dispatch: H2=%d H3=%d err=%v", h2.Load(), h3.Load(), err)
			}
			if s := c.TransportStatus(); s.H2Selected != 0 || s.H3Unreachable != 0 || s.ActiveProbes != 0 {
				t.Fatalf("fallback after terminal error: %+v", s)
			}
			if name == "cancel" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("lost caller deadline", err)
			}
			if name == "http" {
				var response *ConnectResponseError
				if !errors.As(err, &response) || response.HTTPStatus != 403 {
					t.Fatal("lost HTTP response", err)
				}
			}
		})
	}
}

func TestGoH3FallbackSharedHandshake(t *testing.T) {
	var requests atomic.Int32
	c, _ := goH3Fixture(t, "h3-connect", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	const count = 12
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, count)
	for range count {
		go func() {
			probe, err := c.ProbeTransport(ctx)
			if err == nil && (probe.HTTPMajor != 2 || probe.HTTPStatus != 204) {
				err = errors.New("unexpected fallback response")
			}
			done <- err
		}()
	}
	for range count {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	s := c.TransportStatus()
	if requests.Load() != count || s.H3Probes != 1 || s.H3Unreachable != 1 || s.H2Selected != count {
		t.Fatalf("unexpected request or handshake count %d %+v", requests.Load(), s)
	}
}

func TestGoH3FallbackUDPExchangeAndStream(t *testing.T) {
	target := startUDPEcho(t)
	server := &Server{Username: "alice", Password: "secret", AllowPrivate: true, EnableUDP: true, RequireProtocolNegotiation: true}
	c, startH3 := goH3Fixture(t, "h3-post", true, server)
	c.RequireProtocolNegotiation, c.EnableUDP = true, true
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	for _, route := range []string{"h2", "h3"} {
		if route == "h3" {
			startH3()
			c.NotifyNetworkChange()
		}
		packet := Datagram{Address: target.LocalAddr().String(), Payload: []byte("one-shot")}
		got, err := c.ExchangeUDP(ctx, packet)
		if err != nil || got.Address != packet.Address || !bytes.Equal(got.Payload, packet.Payload) {
			t.Fatalf("%s exchange failed: %+v %v", route, got, err)
		}
		stream, err := c.OpenUDP(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		for _, data := range [][]byte{nil, bytes.Repeat([]byte{0x5a}, MaxUDPDatagram-10)} {
			packet.Payload = data
			if err := stream.Send(ctx, packet); err != nil {
				t.Fatal(err)
			}
			got, err = stream.Receive(ctx)
			if err != nil || got.Address != packet.Address || !bytes.Equal(got.Payload, data) {
				t.Fatalf("%s UDP stream failed: %d bytes %v", route, len(got.Payload), err)
			}
		}
		if c.TransportStatus().LastRoute != route {
			t.Fatalf("expected %s, got %+v", route, c.TransportStatus())
		}
	}
}

func TestGoH3FallbackTimeoutAndTransportValidation(t *testing.T) {
	c, _ := goH3Fixture(t, "h3-post", true, http.NotFoundHandler())
	before := c.transport
	for _, timeout := range []time.Duration{-1, 99 * time.Millisecond, 10*time.Second + 1} {
		if err := c.SetQUICBackend("quic-go", true, timeout); err == nil || c.transport != before {
			t.Fatalf("accepted timeout %v or replaced the transport", timeout)
		}
	}
	if err := c.SetTransport("h2-post"); err == nil || c.transport != before || c.nativeTransport != "h3-post" {
		t.Fatal("incompatible transport change discarded fallback policy")
	}
}

func TestBondHTTP3ResetPolicy(t *testing.T) {
	for _, test := range []struct {
		code http3.ErrCode
		want bool
	}{
		{http3.ErrCodeInternalError, true},
		{http3.ErrCodeRequestRejected, true},
		{http3.ErrCodeRequestCanceled, true},
		{http3.ErrCodeRequestIncomplete, true},
		{http3.ErrCodeGeneralProtocolError, false},
		{http3.ErrCodeMessageError, false},
	} {
		native := neqo.StreamResetError(test.code)
		if retryableBondH3(errors.Join(native)) != test.want {
			t.Fatalf("Neqo retry policy for %#x", test.code)
		}
		legacy := &http3.Error{Remote: true, ErrorCode: test.code}
		if retryableBondH3(errors.Join(legacy)) != (test.want && !buildinfo.MozillaOnly) {
			t.Fatalf("compatibility retry policy for %#x", test.code)
		}
	}
}
