//go:build linux

// Package androidtun exposes a gomobile-compatible native TUN session.
package androidtun

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/host/tun/engine"
	"golang.org/x/sys/unix"
)

// Session owns a duplicate TUN descriptor and one VetroffProxy client.
type Session struct {
	client *vetroff.Client
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	failed bool
}

func duplicateFD(fd int32) (int, error) {
	if fd < 0 {
		return -1, errors.New("invalid TUN descriptor")
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return -1, errors.New("cannot duplicate TUN descriptor")
	}
	if err := unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return -1, errors.New("cannot configure TUN descriptor")
	}
	return dup, nil
}

// Start waits for local stack initialization, not remote reachability.
// The caller must establish VpnService with a matching MTU and exclude
// the VPN application's own UID before calling Start.
func Start(link string, fd int32, mtu int32, dns4, dns6 string, tcpOnly bool) (*Session, error) {
	if mtu < 1280 || mtu > 9000 {
		return nil, errors.New("MTU must be 1280..9000")
	}
	dns, err := engine.ParseDNS(dns4, dns6)
	if err != nil {
		return nil, err
	}
	cfg, err := vetroff.ClientConfigFromLink(link)
	if err != nil {
		return nil, errors.New("invalid connection profile")
	}
	if tcpOnly {
		cfg.EnableUDP = false
		cfg.UDPStreaming = false
	}
	client, err := vetroff.NewClient(cfg)
	if err != nil {
		return nil, errors.New("cannot initialize VetroffProxy client")
	}
	dup, err := duplicateFD(fd)
	if err != nil {
		client.Close()
		return nil, err
	}
	return launch(client, func(ctx context.Context, ready func(context.Context) (func() error, error)) error {
		defer unix.Close(dup)
		defer client.Close()
		return engine.Serve(ctx, dup, uint32(mtu), client, cfg.EnableUDP, dns, ready)
	})
}

func launch(client *vetroff.Client, run func(context.Context, func(context.Context) (func() error, error)) error) (*Session, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{client: client, cancel: cancel, done: make(chan struct{})}
	ready := make(chan struct{})
	go func() {
		defer close(s.done)
		defer cancel()
		err := run(ctx, func(ctx context.Context) (func() error, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			close(ready)
			return func() error { return nil }, nil
		})
		s.mu.Lock()
		s.failed = err != nil && ctx.Err() == nil
		s.mu.Unlock()
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case <-ready:
		select {
		case <-s.done:
			return nil, errors.New("TUN session stopped during startup")
		default:
			return s, nil
		}
	case <-s.done:
		return nil, errors.New("TUN stack initialization failed")
	case <-timer.C:
		cancel()
		return nil, errors.New("TUN stack initialization timed out")
	}
}

// Stop is idempotent. The host must also close its original descriptor.
func (s *Session) Stop() error {
	s.cancel()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-s.done:
		return nil
	case <-timer.C:
		return errors.New("TUN session shutdown timed out")
	}
}

func (s *Session) Running() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// LastError returns a fixed diagnostic label, not a connection secret or URL.
func (s *Session) LastError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return "TUN session failed"
	}
	return ""
}

func (s *Session) StatusJSON() string {
	if s.client == nil {
		return "{}"
	}
	data, err := json.Marshal(s.client.Snapshot())
	if err != nil {
		return "{}"
	}
	return string(data)
}

func (s *Session) NotifyNetworkChange() error {
	if s.client == nil || !s.Running() {
		return errors.New("TUN session is not running")
	}
	if err := s.client.NotifyNetworkChange(); err != nil {
		return errors.New("network change notification failed")
	}
	return nil
}
