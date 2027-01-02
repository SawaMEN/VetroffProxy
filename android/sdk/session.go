// Package androidsdk provides a small Java/Kotlin-compatible VetroffProxy API.
// It is a standalone SOCKS adapter, not the sing-box in-process outbound.
package androidsdk

import (
	"encoding/json"
	"errors"
	"net"
	"sync"

	vetroff "github.com/SawaMEN/VetroffProxy"
)

// sessionBackend is the lifecycle boundary for the current Go client. A future
// native backend must implement these semantics before it can be selected.
type sessionBackend interface {
	ServeSOCKS(net.Listener) error
	Snapshot() vetroff.ClientSnapshot
	NotifyNetworkChange() error
	Close() error
}

// Session owns one backend and an optional localhost SOCKS server.
type Session struct {
	mu        sync.Mutex
	client    sessionBackend
	listener  net.Listener
	serveDone chan struct{}
	closed    bool
	stopDone  chan struct{}
	stopErr   error
	lastErr   string
	onStopped func(vetroff.ClientSnapshot)
}

// SocketProtector is implemented by Android VpnService.protect(int).
// The descriptor is borrowed only for this call and must never be closed.
type SocketProtector interface{ Protect(fd int32) bool }

// MaxUDPPayload reports the address-dependent wire budget without dialing.
func MaxUDPPayload(address string) (int, error) { return vetroff.MaxUDPPayload(address) }

// ValidateLink checks the profile against the installed SDK without dialing.
func ValidateLink(link string) error { return vetroff.ValidateClientLink(link) }

// LinkQRCodePNG returns a confidential local QR image.
func LinkQRCodePNG(link string) ([]byte, error) { return vetroff.LinkQRCodePNG(link) }

// CreateRealityLink builds a single-server v2 link entirely in memory.
func CreateRealityLink(serverURL, username, password, transport, serverName, publicKey, shortID, browserProfile string) (string, error) {
	return vetroff.ClientConfigToLink(vetroff.ClientConfig{
		ServerURL: serverURL, Credentials: vetroff.Credentials{Username: username, Password: password},
		Transport: transport, BrowserProfile: browserProfile, TLSBackend: "nss",
		Reality: &vetroff.RealityConfig{ServerName: serverName, PublicKey: publicKey, ShortID: shortID},
	})
}

// CongestionProfilesJSON returns the local selector entries in ru or en.
// No link, credentials or network access are needed.
func CongestionProfilesJSON(language string) string {
	data, err := json.Marshal(vetroff.CongestionProfiles(language))
	if err != nil {
		return "[]"
	}
	return string(data)
}

// NewProtectedSession applies the VPN bypass before each carrier connect.
func NewProtectedSession(link string, protector SocketProtector) (*Session, error) {
	return NewProtectedSessionWithCongestion(link, "", "", protector)
}

// NewProtectedSessionWithCongestion sets local sender policies without changing
// the link. Protection remains mandatory, including on HTTP/2 recovery.
func NewProtectedSessionWithCongestion(link, tcp, quic string, protector SocketProtector) (*Session, error) {
	if protector == nil {
		return nil, errors.New("socket protector required")
	}
	return newSession(link, tcp, quic, protector)
}

func newSession(link, tcp, quic string, protector SocketProtector) (*Session, error) {
	cfg, err := vetroff.ClientConfigFromLink(link)
	if err != nil {
		return nil, err
	}
	cfg.TCPCongestion, cfg.QUICCongestion = tcp, quic
	if protector != nil {
		cfg.ProtectSocket = func(fd int) bool { return protector.Protect(int32(fd)) }
	}
	c, err := vetroff.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Session{client: c}, nil
}

// NewSession validates a canonical vetroff:// link, including its credentials.
// Keep the link confidential; never write it to logs.
func NewSession(link string) (*Session, error) {
	return newSession(link, "", "", nil)
}

// NewSessionWithCongestion is for hosts that already exclude their own UID.
func NewSessionWithCongestion(link, tcp, quic string) (*Session, error) {
	return newSession(link, tcp, quic, nil)
}

// StartSOCKS starts a private, unauthenticated SOCKS5 listener on a random
// 127.0.0.1 TCP port. The Android host owns VPN routing and outer socket bypass.
func (s *Session) StartSOCKS() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.client == nil {
		return 0, net.ErrClosed
	}
	if s.listener != nil {
		return 0, errors.New("SOCKS listener already running")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	s.listener = ln
	s.lastErr = ""
	done := make(chan struct{})
	s.serveDone = done
	client := s.client
	go func() {
		defer close(done)
		_ = client.ServeSOCKS(ln)
		_ = ln.Close()
		s.mu.Lock()
		if !s.closed {
			// Do not expose transport errors, link secrets or remote addresses.
			s.lastErr = "SOCKS listener stopped unexpectedly"
		}
		if s.listener == ln {
			s.listener = nil
		}
		s.mu.Unlock()
	}()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// LifecycleJSON is a local, atomic lifecycle snapshot for Android hosts.
// Running means that the local SOCKS listener exists, not that a remote
// server is reachable. No credentials, remote addresses or raw errors appear.
func (s *Session) LifecycleJSON() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := "idle"
	port := 0
	switch {
	case s.closed:
		state = "stopping"
		if s.stopDone == nil {
			state = "stopped"
		} else {
			select {
			case <-s.stopDone:
				state = "stopped"
			default:
			}
		}
	case s.listener != nil:
		state = "running"
		port = s.listener.Addr().(*net.TCPAddr).Port
	case s.lastErr != "":
		state = "failed"
	}
	data, err := json.Marshal(struct {
		State     string `json:"state"`
		SOCKSPort int    `json:"socks_port"`
		LastError string `json:"last_error"`
	}{state, port, s.lastErr})
	if err != nil {
		return "{}"
	}
	return string(data)
}

// LastError is a fixed diagnostic label without remote addresses or secrets.
func (s *Session) LastError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

// StatusJSON returns secret-free aggregate connection counts and transport state.
func (s *Session) StatusJSON() string {
	s.mu.Lock()
	client := s.client
	s.mu.Unlock()
	if client == nil {
		return "{}"
	}
	data, err := json.Marshal(client.Snapshot())
	if err != nil {
		return "{}"
	}
	return string(data)
}

// NotifyNetworkChange invalidates cached transport paths for new sessions.
func (s *Session) NotifyNetworkChange() error {
	s.mu.Lock()
	client, closed := s.client, s.closed
	s.mu.Unlock()
	if client == nil || closed {
		return net.ErrClosed
	}
	return client.NotifyNetworkChange()
}

// Stop is idempotent and closes all streams and its local SOCKS listener.
func (s *Session) Stop() error {
	s.mu.Lock()
	if s.closed {
		done := s.stopDone
		s.mu.Unlock()
		if done != nil {
			<-done
		}
		s.mu.Lock()
		err := s.stopErr
		s.mu.Unlock()
		return err
	}
	s.closed = true
	done := make(chan struct{})
	s.stopDone = done
	ln, client, serveDone := s.listener, s.client, s.serveDone
	s.listener = nil
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	var err error
	if client != nil {
		err = client.Close()
	}
	if serveDone != nil {
		<-serveDone
	}
	if s.onStopped != nil && client != nil {
		s.onStopped(client.Snapshot())
	}
	s.mu.Lock()
	s.stopErr = err
	close(done)
	s.mu.Unlock()
	return err
}
