//go:build !mozilla

package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func enableTestVAT(t *testing.T, c *Client) {
	t.Helper()
	// Leave room for a QUIC handshake under -race after the fixture starts
	// serving its previously silent socket. Stay well below the 30 s cooldown.
	if err := c.SetQUICBackend("quic-go", true, 750*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	c.FallbackAttemptTimeout = 1400 * time.Millisecond
	if err := c.ConfigureVAT(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableBond(); err != nil {
		t.Fatal(err)
	}
	if !c.bondClient.AutoTune || !c.bondClient.Adaptive || c.bondClient.TrafficMode != "auto" {
		t.Fatal("VAT scheduling disabled")
	}
}

type vatUploads struct {
	h2, h3    atomic.Int32
	recovered chan struct{}
}

// Commit the first upload via failOn at the hub, then lose the acknowledgement.
func vatAckLossServer(t *testing.T, failOn int) (*Server, *vatUploads) {
	t.Helper()
	server := &Server{Username: "alice", Password: "secret", AllowPrivate: true}
	hub := server.NewBondHub()
	t.Cleanup(func() { _ = hub.Close() })
	seen := &vatUploads{recovered: make(chan struct{})}
	server.Bond = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || len(b) == 0 {
			http.Error(w, "bad test record", 400)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		if b[0] == 1 { // Bond upload record.
			counter := &seen.h3
			if r.ProtoMajor == 2 {
				counter = &seen.h2
			}
			if counter.Add(1) == 1 {
				if r.ProtoMajor == failOn {
					rec := httptest.NewRecorder()
					hub.ServeHTTP(rec, r)
					if rec.Code != 200 {
						t.Errorf("first upload status %d", rec.Code)
					}
					select {
					case <-r.Context().Done():
					case <-time.After(4 * time.Second):
						t.Error("lost request was not canceled")
					}
					return
				}
				close(seen.recovered)
			}
		}
		hub.ServeHTTP(w, r)
	})
	return server, seen
}

func TestVATSwitchAfterLostH3WriteAck(t *testing.T) {
	var dials, delivered atomic.Int32
	target := testDestination(t, func(conn net.Conn) {
		dials.Add(1)
		buf := make([]byte, 128)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				delivered.Add(int32(n))
				if _, e := conn.Write(buf[:n]); e != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	})
	server, seen := vatAckLossServer(t, 3)
	c, start := goH3Fixture(t, "h3-connect", true, server)
	start()
	enableTestVAT(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	stream, err := c.bondClient.Open(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	exchange := func(s string) {
		t.Helper()
		if _, err := io.WriteString(stream, s); err != nil {
			t.Fatal(err)
		}
		out := make([]byte, len(s))
		if _, err := io.ReadFull(stream, out); err != nil || string(out) != s {
			t.Fatalf("echo %q: %v", out, err)
		}
	}
	exchange("one")
	// Write is pipelined. The echo can arrive before the upload ACK is lost.
	select {
	case <-seen.recovered:
	case <-ctx.Done():
		t.Fatalf("no H2 upload retry: %+v", c.TransportStatus())
	}
	exchange("two")
	if seen.h2.Load() != 2 || seen.h3.Load() != 1 || c.TransportStatus().VATH2Attempts == 0 {
		t.Fatalf("recovery H2=%d H3=%d", seen.h2.Load(), seen.h3.Load())
	}
	c.NotifyNetworkChange()
	exchange("three")
	if seen.h3.Load() != 2 || delivered.Load() != 11 || dials.Load() != 1 {
		t.Fatalf("H3=%d bytes=%d dials=%d", seen.h3.Load(), delivered.Load(), dials.Load())
	}
}

func TestVATHandshakeAndTrust(t *testing.T) {
	for _, name := range []string{"no-udp", "pin", "auth"} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			server := &Server{Username: "alice", Password: "secret", AllowPrivate: true}
			hub := server.NewBondHub()
			defer hub.Close()
			server.Bond = hub
			c, start := goH3Fixture(t, "h3-connect", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if name == "auth" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				server.ServeHTTP(w, r)
			}))
			if name == "pin" {
				if err := c.SetServerIdentity("", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); err != nil {
					t.Fatal(err)
				}
			}
			if name != "no-udp" {
				start()
			}
			enableTestVAT(t, c)
			target := testDestination(t, func(c net.Conn) { io.Copy(c, c) })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := c.DialContext(ctx, "tcp", target)
			if conn != nil {
				defer conn.Close()
			}
			s := c.TransportStatus()
			if name == "no-udp" {
				if err != nil || s.H2Selected == 0 || s.H3Unreachable != 1 {
					t.Fatalf("H2 fallback: %v %+v", err, s)
				}
				return
			}
			var want int32
			if name == "auth" {
				want = 1
			}
			if err == nil || s.H2Selected != 0 || s.H3Probes != 1 || requests.Load() != want {
				t.Fatalf("trust: requests=%d error=%v status=%+v", requests.Load(), err, s)
			}
		})
	}
}

// A cached negative QUIC handshake must not strand the session on H2 when
// the TCP path subsequently stops returning acknowledgements.
func TestVATRecoversFromH2BeforeHandshakeCooldown(t *testing.T) {
	var dials atomic.Int32
	target := testDestination(t, func(conn net.Conn) { dials.Add(1); io.Copy(conn, conn) })
	server, seen := vatAckLossServer(t, 2)
	c, start := goH3Fixture(t, "h3-connect", true, server)
	enableTestVAT(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	stream, err := c.bondClient.Open(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if c.TransportStatus().H3Unreachable != 1 {
		t.Fatal("expected blocked UDP at setup")
	}
	start()
	if _, err := io.WriteString(stream, "payload"); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(stream)
	status := c.TransportStatus()
	if status.VATH3Recoveries != 1 || status.VATH3UploadACKs != 1 || status.VATH2UploadACKs != 0 {
		t.Fatalf("expected a single confirmed H3 upload before cooldown: %+v", status)
	}
	if err != nil || string(data) != "payload" || seen.h2.Load() != 1 || seen.h3.Load() != 1 || dials.Load() != 1 {
		t.Fatalf("H2=%d H3=%d bytes=%d dials=%d err=%v", seen.h2.Load(), seen.h3.Load(), len(data), dials.Load(), err)
	}
}

func TestVATUDPRecoversWithoutDuplicateOrRebinding(t *testing.T) {
	for _, failOn := range []int{2, 3} {
		t.Run(map[int]string{2: "H2toH3", 3: "H3toH2"}[failOn], func(t *testing.T) {
			dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer dst.Close()
			server, seen := vatAckLossServer(t, failOn)
			server.EnableUDP = true
			c, start := goH3Fixture(t, "h3-connect", true, server)
			if failOn == 3 {
				start()
			}
			c.EnableUDP, c.UDPStreaming = true, true
			enableTestVAT(t, c)
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			u, err := c.OpenUDP(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			if failOn == 2 {
				start()
			}
			var source string
			for i, payload := range [][]byte{[]byte("first"), {}, bytes.Repeat([]byte{7}, 1222), []byte("last")} {
				if i == 1 {
					// A parallel read can win the single H3 recovery trial while
					// the original upload is acknowledged on H2. Do not wait
					// for a second upload before actually sending it.
					for {
						s := c.TransportStatus()
						if (failOn == 2 && s.VATH3Recoveries > 0) || (failOn == 3 && s.VATH2UploadACKs > 0) {
							break
						}
						select {
						case <-ctx.Done():
							t.Fatalf("no recovery, H2=%d H3=%d status=%+v", seen.h2.Load(), seen.h3.Load(), s)
						case <-time.After(5 * time.Millisecond):
						}
					}
				}
				if i == 2 {
					// Check the return path before explicitly resetting route quality.
					select {
					case <-seen.recovered:
					case <-ctx.Done():
						t.Fatalf("upload stayed on the old path: %+v", c.TransportStatus())
					}
					c.NotifyNetworkChange()
				}
				if err := u.Send(ctx, Datagram{Address: dst.LocalAddr().String(), Payload: payload}); err != nil {
					t.Fatal(err)
				}
				_ = dst.SetReadDeadline(time.Now().Add(4 * time.Second))
				var buf [1300]byte
				n, peer, err := dst.ReadFromUDP(buf[:])
				if err != nil || !bytes.Equal(buf[:n], payload) {
					t.Fatalf("packet %d out of order or duplicated: %v", i, err)
				}
				if i == 0 {
					source = peer.String()
				} else if peer.String() != source {
					t.Fatal("changed UDP exit socket")
				}
				if _, err := dst.WriteToUDP(buf[:n], peer); err != nil {
					t.Fatal(err)
				}
				got, err := u.Receive(ctx)
				if err != nil || !bytes.Equal(got.Payload, payload) || got.Address != dst.LocalAddr().String() {
					t.Fatal("bad reply", i, err)
				}
			}
			s := c.TransportStatus()
			if !s.VATUDP || s.NetworkChanges == 0 || (failOn == 2 && s.VATH3UploadACKs == 0) || (failOn == 3 && s.VATH2UploadACKs == 0) {
				t.Fatalf("missing VAT recovery observations: %+v", s)
			}
			if seen.h2.Load() == 0 || seen.h3.Load() == 0 {
				t.Fatal("both paths required")
			}
		})
	}
}

func TestVATUDPRequiresHubOptIn(t *testing.T) {
	s := &Server{Username: "alice", Password: "secret"}
	hub := s.NewBondHub()
	defer hub.Close()
	s.Bond = hub
	c, start := goH3Fixture(t, "h3-connect", true, s)
	start()
	c.EnableUDP = true
	enableTestVAT(t, c)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if u, err := c.OpenUDP(ctx); err == nil {
		u.Close()
		t.Fatal("hub did not allow UDP")
	}
	if c.TransportStatus().H2Selected != 0 {
		t.Fatal("unexpected downgrade")
	}
}
