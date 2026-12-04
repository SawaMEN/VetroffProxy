package androidsdk

import (
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
)

func TestInvalidProfileIsRejected(t *testing.T) {
	if _, err := NewSession("vetroff://bad-profile"); err == nil {
		t.Fatal("invalid link was accepted")
	}
}

func TestStopIsIdempotent(t *testing.T) {
	s := &Session{}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartSOCKS(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("stopped session started SOCKS: %v", err)
	}
	if err := s.NotifyNetworkChange(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("stopped session notification: %v", err)
	}
}

func TestEmptySessionDoesNotExposeCredentials(t *testing.T) {
	s := &Session{}
	if s.StatusJSON() != "{}" {
		t.Fatal("unexpected empty status")
	}
	if strings.Contains(s.LastError(), "vetroff://") {
		t.Fatal("last error contains a profile")
	}
}

type lifecycleBackend struct {
	started   chan struct{}
	closing   chan struct{}
	release   chan struct{}
	serveExit chan struct{}
	once      sync.Once
}

func (b *lifecycleBackend) ServeSOCKS(listener net.Listener) error {
	close(b.started)
	defer close(b.serveExit)
	_, err := listener.Accept()
	return err
}

func (b *lifecycleBackend) Snapshot() vetroff.ClientSnapshot { return vetroff.ClientSnapshot{} }
func (b *lifecycleBackend) NotifyNetworkChange() error       { return nil }

func (b *lifecycleBackend) Close() error {
	b.once.Do(func() { close(b.closing) })
	<-b.release
	return nil
}

func TestConcurrentStopJoinsBackendAndListener(t *testing.T) {
	b := &lifecycleBackend{
		started: make(chan struct{}), closing: make(chan struct{}),
		release: make(chan struct{}), serveExit: make(chan struct{}),
	}
	s := &Session{client: b}
	if _, err := s.StartSOCKS(); err != nil {
		t.Fatal(err)
	}
	<-b.started
	var release sync.Once
	unblock := func() { release.Do(func() { close(b.release) }) }
	defer unblock()
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- s.Stop() }()
	select {
	case <-b.closing:
	case <-time.After(time.Second):
		t.Fatal("backend close did not start")
	}
	assertLifecycle(t, s, "stopping", 0)
	go func() { second <- s.Stop() }()
	select {
	case <-second:
		t.Fatal("second stop returned before backend cleanup")
	case <-time.After(20 * time.Millisecond):
	}
	if err := s.NotifyNetworkChange(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closing session accepted a network change: %v", err)
	}
	unblock()
	for _, result := range []chan error{first, second} {
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("shutdown did not finish")
		}
	}
	select {
	case <-b.serveExit:
	default:
		t.Fatal("stop returned before SOCKS worker exited")
	}
}

func assertLifecycle(t *testing.T, s *Session, want string, port int) {
	t.Helper()
	var got struct {
		State     string `json:"state"`
		SOCKSPort int    `json:"socks_port"`
	}
	if err := json.Unmarshal([]byte(s.LifecycleJSON()), &got); err != nil {
		t.Fatal(err)
	}
	if got.State != want || got.SOCKSPort != port {
		t.Fatalf("lifecycle=%+v, want %s/%d", got, want, port)
	}
}

func TestLifecycleJSONWithRealSession(t *testing.T) {
	link, err := profile.Encode(profile.Config{
		Version: 1, Servers: []string{"https://example.com"},
		Username: "test", Password: "private-test-password",
		Transport: "h2-connect", TLSBackend: "go",
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSession(link)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	assertLifecycle(t, s, "idle", 0)
	port, err := s.StartSOCKS()
	if err != nil {
		t.Fatal(err)
	}
	assertLifecycle(t, s, "running", port)
	if strings.Contains(s.LifecycleJSON(), "private-test-password") ||
		strings.Contains(s.LifecycleJSON(), "example.com") {
		t.Fatal("lifecycle leaked profile data")
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	assertLifecycle(t, s, "stopped", 0)
}

type exitedBackend struct{ lifecycleBackend }

func (*exitedBackend) ServeSOCKS(net.Listener) error { return nil }
func (*exitedBackend) Close() error                  { return nil }

func TestUnexpectedListenerExitClosesSocket(t *testing.T) {
	s := &Session{client: &exitedBackend{}}
	port, err := s.StartSOCKS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	s.mu.Lock()
	done := s.serveDone
	s.mu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("listener did not exit")
	}
	assertLifecycle(t, s, "failed", 0)
	if s.LastError() == "" {
		t.Fatal("unexpected clean exit was not reported")
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal("listener socket not released:", err)
	}
	_ = ln.Close()
}
