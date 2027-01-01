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

// Session owns a duplicate TUN descriptor and one transport backend.
type Session struct {
	traffic *engine.TrafficStats
	client  *vetroff.Client
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	mu      sync.Mutex
	failed  bool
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
	return start(link, fd, mtu, dns4, dns6, tcpOnly, "", "", nil)
}

// SocketProtector borrows an outer socket for VpnService.protect(int).
type SocketProtector interface{ Protect(fd int32) bool }

// StartProtected requires protection of every physical carrier connection.
// The host still owns bootstrap DNS and the original TUN descriptor.
func StartProtected(link string, fd, mtu int32, dns4, dns6 string, tcpOnly bool, protector SocketProtector) (*Session, error) {
	return StartProtectedWithCongestion(link, fd, mtu, dns4, dns6, tcpOnly, "", "", protector)
}

// StartProtectedWithCongestion applies the local TCP and QUIC sender choices
// to the outer carriers. tcpOnly controls the inner TUN traffic independently.
func StartProtectedWithCongestion(link string, fd, mtu int32, dns4, dns6 string, tcpOnly bool, tcp, quic string, protector SocketProtector) (*Session, error) {
	if protector == nil {
		return nil, errors.New("socket protector required")
	}
	return start(link, fd, mtu, dns4, dns6, tcpOnly, tcp, quic, protector)
}

func start(link string, fd, mtu int32, dns4, dns6 string, tcpOnly bool, tcp, quic string, protector SocketProtector) (*Session, error) {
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
	cfg.TCPCongestion, cfg.QUICCongestion = tcp, quic
	if protector != nil {
		cfg.ProtectSocket = func(fd int) bool { return protector.Protect(int32(fd)) }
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

// StartExperimentalNecko connects the native packet engine to an already
// started and authenticated Android Gecko listener. The host MUST establish
// VpnService with a matching MTU and exclude its own UID before calling this.
// This API does not qualify network routing or manage the Gecko process.
func StartExperimentalNecko(listenerPort int32, ipcToken string, fd int32, mtu int32, dns4, dns6 string, tcpOnly bool, maxConnections int32) (*Session, error) {
	if mtu < 1280 || mtu > 9000 {
		return nil, errors.New("MTU must be 1280..9000")
	}
	dns, err := engine.ParseDNS(dns4, dns6)
	if err != nil {
		return nil, err
	}
	backend, err := engine.NewNeckoBackend(int(listenerPort), ipcToken, int(maxConnections))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	err = backend.Check(ctx)
	cancel()
	if err != nil {
		backend.Close()
		return nil, errors.New("Necko listener authentication failed")
	}
	dup, err := duplicateFD(fd)
	if err != nil {
		backend.Close()
		return nil, err
	}
	traffic := new(engine.TrafficStats)
	session, err := launch(nil, func(ctx context.Context, ready func(context.Context) (func() error, error)) error {
		defer unix.Close(dup)
		defer backend.Close()
		return engine.ServeBackendWithTraffic(ctx, dup, uint32(mtu), backend, !tcpOnly, dns, ready, traffic)
	})
	if err != nil {
		return nil, err
	}
	session.traffic = traffic
	return session, nil
}

func launch(client *vetroff.Client, run func(context.Context, func(context.Context) (func() error, error)) error) (*Session, error) {
	return launchWithTimeouts(client, run, 10*time.Second, 5*time.Second)
}

func launchWithTimeouts(client *vetroff.Client, run func(context.Context, func(context.Context) (func() error, error)) error, startupTimeout, cleanupTimeout time.Duration) (*Session, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{client: client, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	ready := make(chan struct{})
	go func() {
		defer close(s.done)
		defer cancel()
		_ = run(ctx, func(ctx context.Context) (func() error, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			close(ready)
			return func() error { return nil }, nil
		})
		s.mu.Lock()
		// Even a clean, unsolicited worker exit is a lost TUN session.
		s.failed = ctx.Err() == nil
		s.mu.Unlock()
	}()
	timer := time.NewTimer(startupTimeout)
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
		// Do not return an ordinary startup failure while cleanup still owns
		// the duplicated descriptor. A stuck worker requires process disposal.
		if !s.wait(cleanupTimeout) {
			return nil, errors.New("TUN startup cleanup timed out; discard host process")
		}
		return nil, errors.New("TUN stack initialization timed out")
	}
}

// Stop is idempotent. The host must also close its original descriptor.
func (s *Session) Stop() error {
	if s.cancel == nil {
		return nil
	}
	s.cancel()
	if !s.wait(5 * time.Second) {
		return errors.New("TUN session shutdown timed out")
	}
	return nil
}

func (s *Session) wait(timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.done:
		return true
	case <-timer.C:
		return false
	}
}

// State reports local worker lifecycle, not remote reachability. Stopping
// means cancellation has been requested but resource cleanup has not joined.
func (s *Session) State() string {
	if s.ctx == nil || s.done == nil {
		return "uninitialized"
	}
	select {
	case <-s.done:
		if s.LastError() != "" {
			return "failed"
		}
		return "stopped"
	default:
		if s.ctx.Err() != nil {
			return "stopping"
		}
		return "running"
	}
}

func (s *Session) Running() bool {
	return s.State() == "running"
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

// TrafficJSON returns aggregate relay payload bytes; no traffic metadata.
func (s *Session) TrafficJSON() string {
	return s.traffic.JSON()
}

func (s *Session) StatusJSON() string {
	if s.ctx == nil {
		return "{}"
	}
	if s.client == nil {
		return `{"engine":"necko-external","qualified":false}`
	}
	data, err := json.Marshal(s.client.Snapshot())
	if err != nil {
		return "{}"
	}
	return string(data)
}

func (s *Session) NotifyNetworkChange() error {
	if !s.Running() {
		return errors.New("TUN session is not running")
	}
	if s.client == nil {
		s.cancel()
		return errors.New("Necko network changed; stop the native runtime and reinitialize")
	}
	if err := s.client.NotifyNetworkChange(); err != nil {
		return errors.New("network change notification failed")
	}
	return nil
}
