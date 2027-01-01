package tunnel

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/access"
	"github.com/SawaMEN/VetroffProxy/internal/bond"
	"github.com/SawaMEN/VetroffProxy/internal/stealth"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
)

func TestCoverProtocolRelativeRedirect(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "docs")
	if err := os.Mkdir(sub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "index.html"), []byte("ok"), 0644); err != nil {
		t.Fatal(err)
	}
	cover, err := NewCover(root)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.com//docs", nil)
	req.URL.Path = "//docs"
	rec := httptest.NewRecorder()
	cover.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status %d, want 301", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if strings.HasPrefix(loc, "//") || loc != "/docs/" {
		t.Fatalf("protocol-relative redirect Location=%q, want /docs/", loc)
	}
}

func TestIdentityViewPreservesPrimaryPinAndRejectsConflict(t *testing.T) {
	pin := "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	conflictPin := "sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	primaryPol := tlsidentity.Policy{SNI: "primary.example", PinSHA256: pin}
	tr := &auditTransport{}
	entry := &identityEntry{transport: tr}
	entry.touched.Store(time.Now().UnixNano())
	pool := &identityPool{
		primary: "https://node.example",
		policy:  primaryPol,
		entries: map[identityKey]*identityEntry{
			{origin: "https://node.example", policy: primaryPol}: entry,
		},
	}
	view := identityView{
		pool: pool,
		policies: map[string]tlsidentity.Policy{
			// Manifest specifies SNI without pin for primary: primary pin must still be enforced.
			"https://node.example": {SNI: "primary.example"},
		},
	}
	req := httptest.NewRequest(http.MethodGet, "https://node.example/", nil)
	if _, err := view.RoundTrip(req); err != nil {
		t.Fatalf("primary RoundTrip failed: %v", err)
	}
	if !tr.called {
		t.Fatal("primary pinned transport was not selected")
	}

	// Conflicting pin on primary must be rejected.
	view.policies["https://node.example"] = tlsidentity.Policy{PinSHA256: conflictPin}
	if _, err := view.RoundTrip(req); err == nil {
		t.Fatal("conflicting primary pin accepted")
	}
}

func TestServerBlocksRecursiveCarrierNesting(t *testing.T) {
	s := &Server{
		Username: "alice",
		Password: "secret",
		Cover: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTeapot)
		}),
	}
	req := httptest.NewRequest(http.MethodPost, "https://node.example"+xhttp.Path, nil)
	req.ProtoMajor = 2
	req.Header.Set("Proxy-Authorization", basicAuth("alice", "secret"))
	req = req.WithContext(withInnerCarrier(req.Context()))
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusTeapot {
		t.Fatalf("nested XHTTP carrier was not blocked to cover: status %d", rec.Code)
	}
}

func TestProbeGuardRejectsHTTP11AndIsolatesPerOwner(t *testing.T) {
	key, err := stealth.GenerateProbeKey()
	if err != nil {
		t.Fatal(err)
	}
	const secretA = "random-test-alice-credential-0123456789"
	const secretB = "random-test-bob-credential-9876543210"
	ctrl, err := access.New(access.Document{
		Version: 1,
		Users: []access.User{
			{ID: "a", Username: "alice", Password: secretA},
			{ID: "b", Username: "bob", Password: secretB},
		},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()

	s := &Server{
		Access:   ctrl,
		ProbeKey: key,
		Cover: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTeapot)
		}),
	}

	// HTTP/1.1 non-WSS POST with valid ProbeKey must NOT be accepted as candidate.
	proof11, err := stealth.NewProbeProof(key)
	if err != nil {
		t.Fatal(err)
	}
	req11 := httptest.NewRequest(http.MethodPost, "https://node.example"+postPath, nil)
	req11.ProtoMajor = 1
	req11.Header.Set("Proxy-Authorization", basicAuth("alice", secretA))
	req11.Header.Set(stealth.ProbeHeader, proof11)
	rec11 := httptest.NewRecorder()
	s.ServeHTTP(rec11, req11)
	if rec11.Code != http.StatusTeapot {
		t.Fatalf("HTTP/1.1 POST bypassed candidate filter: status %d", rec11.Code)
	}

	// Pre-fill alice's per-owner replay cache to MaxProbeCache and verify bob is unaffected.
	aliceReq := httptest.NewRequest(http.MethodPost, "https://node.example"+postPath, nil)
	aliceReq.Header.Set("Proxy-Authorization", basicAuth("alice", secretA))
	aliceCtx, aliceDone, err := ctrl.Begin(aliceReq)
	if err != nil {
		t.Fatal(err)
	}
	defer aliceDone()
	aliceOwner := access.Owner(aliceCtx)

	s.probeMu.Lock()
	s.probeUsedByOwner = map[string]map[string]int64{
		aliceOwner: make(map[string]int64, stealth.MaxProbeCache),
	}
	expiry := time.Now().Unix() + 60
	for i := range stealth.MaxProbeCache {
		s.probeUsedByOwner[aliceOwner][strconv.Itoa(i)] = expiry
	}
	s.probeMu.Unlock()

	bobProof, err := stealth.NewProbeProof(key)
	if err != nil {
		t.Fatal(err)
	}
	bobReq := httptest.NewRequest(http.MethodPost, "https://node.example"+postPath, nil)
	bobReq.ProtoMajor = 2
	bobReq.Header.Set("Proxy-Authorization", basicAuth("bob", secretB))
	bobReq.Header.Set(stealth.ProbeHeader, bobProof)
	bobCtx, bobDone, err := ctrl.Begin(bobReq)
	if err != nil {
		t.Fatal(err)
	}
	defer bobDone()
	bobReq = bobReq.WithContext(bobCtx)
	if !s.acceptProbe(httptest.NewRecorder(), bobReq) {
		t.Fatal("alice's full probe replay cache blocked bob")
	}
}

func TestBondNetConnCleanHalfCloseReturnsEOF(t *testing.T) {
	hub := &bond.Hub{
		MaxSessions: 4,
		Dial: func(ctx context.Context, target string) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				_, _ = b.Write([]byte("final-bytes"))
			}()
			return a, nil
		},
	}
	defer hub.Close()
	srv := httptest.NewUnstartedServer(hub)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	endpoint, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	bc := &bond.Client{Endpoints: []*url.URL{endpoint, endpoint}, Transport: srv.Client().Transport}
	c := &Client{bondClient: bc}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := c.dialBond(ctx, "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("clean half-close read returned %v, want nil (io.EOF)", err)
	}
	if string(got) != "final-bytes" {
		t.Fatalf("got %q, want final-bytes", string(got))
	}
}
