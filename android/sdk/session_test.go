package androidsdk

import (
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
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
