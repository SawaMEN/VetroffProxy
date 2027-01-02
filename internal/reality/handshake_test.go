package reality

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	id "github.com/SawaMEN/VetroffProxy/internal/realityidentity"
	"golang.org/x/crypto/cryptobyte"
)

func testPair(t *testing.T) (*Client, *Server) {
	t.Helper()
	cfg, err := id.GenerateIdentity(false)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := cfg.Client(cfg.ShortIDs[0])
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient("test.example", pub)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer("test.example", cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

// Independent ephemeral components exercise the precedence rule for clients
// that include both shares. NSS itself is exercised by the native tests.
func hello(t *testing.T, c *Client, hybridOnly bool) ([]byte, []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ecdh.X25519().NewPublicKey(c.public[:])
	if err != nil {
		t.Fatal(err)
	}
	shared, err := k.ECDH(pub)
	if err != nil {
		t.Fatal(err)
	}
	var b cryptobyte.Builder
	header := make([]byte, 71)
	header[0], header[4], header[5], header[38] = 1, 3, 3, 32
	_, _ = rand.Read(header[6:38])
	b.AddBytes(header)
	b.AddBytes([]byte{0, 2, 0x13, 1, 1, 0})
	b.AddUint16LengthPrefixed(func(e *cryptobyte.Builder) {
		e.AddUint16(0)
		e.AddUint16LengthPrefixed(func(v *cryptobyte.Builder) {
			v.AddUint16LengthPrefixed(func(names *cryptobyte.Builder) {
				names.AddUint8(0)
				names.AddUint16LengthPrefixed(func(n *cryptobyte.Builder) { n.AddBytes([]byte(c.name)) })
			})
		})
		e.AddUint16(51)
		e.AddUint16LengthPrefixed(func(v *cryptobyte.Builder) {
			v.AddUint16LengthPrefixed(func(shares *cryptobyte.Builder) {
				shares.AddUint16(4588)
				shares.AddUint16LengthPrefixed(func(s *cryptobyte.Builder) {
					s.AddBytes(make([]byte, 1184))
					if hybridOnly {
						s.AddBytes(k.PublicKey().Bytes())
					} else {
						s.AddBytes(make([]byte, 32))
					}
				})
				if !hybridOnly {
					shares.AddUint16(29)
					shares.AddUint16LengthPrefixed(func(s *cryptobyte.Builder) { s.AddBytes(k.PublicKey().Bytes()) })
				}
			})
		})
	})
	msg := b.BytesOrPanic()
	binary.BigEndian.PutUint32(msg, 1<<24|uint32(len(msg)-4))
	return shared, msg
}

func TestRealityProof(t *testing.T) {
	for _, bad := range []string{"", "hello", "leaf", "signature", "transcript", "order", "wrong id", "wrong name", "wrong key"} {
		t.Run(bad, func(t *testing.T) {
			c, s := testPair(t)
			switch bad {
			case "wrong id":
				c.shortID[0] ^= 1
			case "wrong name":
				c.name = "other.example"
			case "wrong key":
				c, _ = testPair(t)
			}
			secret, msg := hello(t, c, false)
			ch, sh := c.Start(), s.Start()
			defer ch.Close()
			defer sh.Close()
			if ch.Step(sealHello, secret, msg) != 1 {
				t.Fatal("seal")
			}
			if bad == "hello" {
				msg[73] ^= 1
			}
			ok := sh.Step(openHello, msg[4:], nil) == 1
			if bad == "hello" || bad == "wrong id" || bad == "wrong name" || bad == "wrong key" {
				if ok || sh.Step(issueLeaf, nil, make([]byte, 1024)) != 0 {
					t.Fatal("accepted invalid hello")
				}
				return
			}
			if !ok {
				t.Fatal("open")
			}
			leaf := make([]byte, 1024)
			n := sh.Step(issueLeaf, nil, leaf)
			if n == 0 {
				t.Fatal("issue")
			}
			if bad == "order" {
				if ch.Step(verifyTranscript, make([]byte, 32), make([]byte, 64)) != 0 || ch.Step(checkLeaf, leaf[:n], nil) != 0 {
					t.Fatal("out of order")
				}
				return
			}
			if bad == "leaf" {
				leaf[n-1] ^= 1
			}
			ok = ch.Step(checkLeaf, leaf[:n], nil) == 1
			if bad == "leaf" {
				if ok {
					t.Fatal("forged leaf")
				}
				return
			}
			if !ok {
				t.Fatal("check")
			}
			hash, sig := make([]byte, 48), make([]byte, 64)
			if sh.Step(signTranscript, hash, sig) != 64 || !sh.Complete() {
				t.Fatal("sign")
			}
			if bad == "signature" {
				sig[0] ^= 1
			}
			if bad == "transcript" {
				hash[1] ^= 1
			}
			if (ch.Step(verifyTranscript, hash, sig) == 1) != (bad == "") || ch.Complete() != (bad == "") {
				t.Fatal("verification")
			}
			ch.Close()
			if ch.Complete() || ch.auth != nil || ch.peer != nil {
				t.Fatal("retained handshake state")
			}
		})
	}
}

func TestRealityClockReplayAndCapacity(t *testing.T) {
	c, s := testPair(t)
	now := time.Now().Unix()
	for _, delta := range []int64{-61, -60, 0, 60, 61} {
		secret, msg := hello(t, c, true)
		if !c.Start().seal(secret, msg, now+delta) {
			t.Fatal("seal")
		}
		var wg sync.WaitGroup
		var accepted atomic.Int32
		for range 24 {
			wg.Go(func() {
				h := s.Start()
				defer h.Close()
				if h.open(msg[4:], now) {
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		want := int32(1)
		if delta < -60 || delta > 60 {
			want = 0
		}
		if accepted.Load() != want {
			t.Fatalf("delta %d accepted %d", delta, accepted.Load())
		}
		if delta == 60 && s.Start().open(msg[4:], now+120) {
			t.Fatal("replay within skew window")
		}
	}
	s.seen = make(map[[32]byte]int64)
	for i := range maxEntries {
		var token [32]byte
		binary.BigEndian.PutUint32(token[:], uint32(i+1))
		s.seen[token] = now
	}
	if s.admit([32]byte{}, now, now, c.shortID[:]) {
		t.Fatal("evicted a valid entry")
	}
	if !s.admit([32]byte{}, now, now+1, c.shortID[:]) || len(s.seen) != 1 {
		t.Fatal("expiry")
	}
}

func TestRealityMalformedHello(t *testing.T) {
	c, _ := testPair(t)
	_, msg := hello(t, c, false)
	for i := range msg {
		data := bytes.Clone(msg[:i])
		if len(data) >= 4 {
			binary.BigEndian.PutUint32(data, 1<<24|uint32(i-4))
		}
		if share, _ := helloFields(data, c.Name(), false); share != nil {
			t.Fatalf("truncation %d", i)
		}
	}
	if share, _ := helloFields(make([]byte, maxHello+1), c.Name(), false); share != nil {
		t.Fatal("oversize")
	}
}

// Construct an independent QUIC encoding from the same key shares. No
// compatibility session ID is allowed, even when it contains a valid TCP tag.
func quicHello(t *testing.T, c *Client) ([]byte, []byte) {
	t.Helper()
	shared, tcp := hello(t, c, false)
	msg := append(bytes.Clone(tcp[:38]), 0)
	msg = append(msg, tcp[71:]...)
	msg = append(msg, 0, 16, 0, 8, 0, 6, 2, 'h', '3', 2, 0xaa, 0xaa)
	msg = append(msg, 0, 57, 0, 3, 1, 1, 15)
	msg = append(msg, 0xff, 0x56, 0, 33, 1)
	msg = append(msg, make([]byte, 32)...)
	resizeQUICHello(msg)
	return shared, msg
}

func resizeQUICHello(msg []byte) {
	binary.BigEndian.PutUint32(msg, 1<<24|uint32(len(msg)-4))
	binary.BigEndian.PutUint16(msg[45:], uint16(len(msg)-47))
}

func TestRealityQUICBindingAndReplay(t *testing.T) {
	c, s := testPair(t)
	now := time.Now().Unix()
	secret, msg := quicHello(t, c)
	h := c.StartQUIC()
	defer h.Close()
	if !h.seal(secret, msg, now) || msg[38] != 0 {
		t.Fatal("QUIC session ID")
	}
	if s.Start().open(msg[4:], now) {
		t.Fatal("QUIC tag accepted as TCP")
	}
	_, tcp := hello(t, c, false)
	if s.StartQUIC().open(tcp[4:], now) {
		t.Fatal("QUIC accepted non-empty session ID")
	}
	for _, index := range []int{6, len(msg) - 45, len(msg) - 38, len(msg) - 33, len(msg) - 1} {
		bad := bytes.Clone(msg)
		bad[index] ^= 1
		if s.StartQUIC().open(bad[4:], now) {
			t.Fatalf("unbound byte %d", index)
		}
	}
	for _, suffix := range [][]byte{msg[len(msg)-37:], {0, 41, 0, 0}, {0, 42, 0, 0}, {0, 57, 0, 0}, {0, 16, 0, 0}} {
		bad := append(bytes.Clone(msg), suffix...)
		resizeQUICHello(bad)
		if _, proof := helloFields(bad, c.Name(), true); proof != nil {
			t.Fatal("accepted duplicate or unsafe extension")
		}
	}
	missing := bytes.Clone(msg[:len(msg)-37])
	resizeQUICHello(missing)
	if _, proof := helloFields(missing, c.Name(), true); proof != nil {
		t.Fatal("missing proof")
	}
	if s.StartQUIC().open(msg[4:], now+61) || s.StartQUIC().open(msg[4:], now-61) {
		t.Fatal("clock skew")
	}
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for range 24 {
		wg.Go(func() {
			h := s.StartQUIC()
			defer h.Close()
			if h.open(msg[4:], now) {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("same proof accepted %d times", accepted.Load())
	}
	if s.StartQUIC().open(msg[4:], now+60) {
		t.Fatal("replayed at boundary")
	}
	tls := c.Start()
	defer tls.Close()
	if tls.derive(secret, msg[6:38]) == nil || bytes.Equal(tls.auth, h.auth) {
		t.Fatal("TCP and QUIC keys must be distinct")
	}
}

func TestSharedReplayCacheAcrossListenerReload(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	if err := Generate(dir, "vpn.example"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "server.json")
	cache := new(ReplayCache)
	var listeners []*Server
	for range 2 {
		s, err := LoadServerWithCache(path, cache)
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, s)
	}
	var accepts atomic.Int32
	var wg sync.WaitGroup
	now := time.Now().Unix()
	for i := range 32 {
		s := listeners[i%2]
		wg.Go(func() {
			if s.admit([32]byte{1}, now, now, s.ids[0][:]) {
				accepts.Add(1)
			}
		})
	}
	wg.Wait()
	if accepts.Load() != 1 {
		t.Fatalf("accepted %d times", accepts.Load())
	}
	reloaded, err := LoadServerWithCache(path, cache)
	if err != nil || reloaded.admit([32]byte{1}, now, now, reloaded.ids[0][:]) {
		t.Fatal("replay on restart", err)
	}
	if _, err := LoadServerWithCache(path+".missing", cache); err == nil {
		t.Fatal("identity was not revalidated")
	}
}
