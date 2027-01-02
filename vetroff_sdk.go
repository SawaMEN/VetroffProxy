package vetroff

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/tunnel"
)

// SDKSchema versions the exported integration semantics, independently of the
// wire draft and release tag. Schema 1 is experimental: pin a tested commit.
const SDKSchema = buildinfo.SDKSchema

// BuildInfo identifies the actual linked backends; it does not probe a server.
type BuildInfo = buildinfo.Info

func RuntimeInfo() BuildInfo { return buildinfo.Current() }

// CongestionProfile describes one local TCP or QUIC selection.
type CongestionProfile = congestion.Profile

// CongestionProfiles returns an independent catalogue in Russian ("ru") or
// English (default). Availability is checked without sending any traffic.
func CongestionProfiles(language string) []CongestionProfile {
	return congestion.Profiles(language, RuntimeInfo().QUICBackends)
}

// ClientSnapshot contains local aggregate counts only, without target addresses,
// credentials, node hostnames, request contents or arbitrary error messages.
type ClientSnapshot struct {
	Schema         int             `json:"schema"`
	Closed         bool            `json:"closed"`
	Pending        int             `json:"pending"`
	TCPConnections int             `json:"tcp_connections"`
	UDPConnections int             `json:"udp_connections"`
	SOCKSListeners int             `json:"socks_listeners"`
	Limit          int             `json:"limit"`
	Transport      TransportStatus `json:"transport"`
}

func (c *Client) Snapshot() ClientSnapshot {
	c.mu.Lock()
	s := ClientSnapshot{Schema: SDKSchema, Closed: c.closed, Pending: c.pending,
		TCPConnections: len(c.conns), UDPConnections: len(c.udpConns),
		SOCKSListeners: len(c.listeners), Limit: c.limit}
	c.mu.Unlock()
	s.Transport = c.Status()
	return s
}

// StatusEvent is a sampled state, not a reliable operation or traffic log.
// Sequence gaps mean an unread sample was replaced. The final closed snapshot
// may still contain operations which are unwinding after Close started.
type StatusEvent struct {
	Schema   int            `json:"schema"`
	Sequence uint64         `json:"sequence"`
	Snapshot ClientSnapshot `json:"snapshot"`
}

// WatchStatus emits an initial snapshot, then samples at interval (100ms–1h).
// One buffered value per watcher bounds memory; slow readers never block traffic.
// Cancel ctx to release a watcher. Client.Close publishes a closed snapshot and
// closes the channel. Caller cancellation just closes the channel.
func (c *Client) WatchStatus(ctx context.Context, interval time.Duration) (<-chan StatusEvent, error) {
	if interval < 100*time.Millisecond || interval > time.Hour {
		return nil, errors.New("status interval must be 100ms through 1h")
	}
	out := make(chan StatusEvent, 1)
	go func() {
		defer close(out)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		var seq uint64
		publish := func() bool {
			s := c.Snapshot()
			seq++
			event := StatusEvent{Schema: SDKSchema, Sequence: seq, Snapshot: s}
			select {
			case <-out:
			default:
			}
			out <- event // sole sender; channel always has one free slot
			return s.Closed
		}
		if ctx.Err() != nil {
			return
		}
		if publish() {
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.ctx.Done():
				publish()
				return
			case <-ticker.C:
				if publish() {
					return
				}
			}
		}
	}()
	return out, nil
}

// ServeSOCKSContext takes ownership of listener. Canceling ctx stops this SOCKS
// service and its accepted connections; other SDK connections remain usable.
// Canceling a DialContext only cancels setup, not an established TCP stream.
func (c *Client) ServeSOCKSContext(ctx context.Context, listener net.Listener) error {
	return c.serveSOCKS(ctx, listener)
}

// ServerHTTPSConfig configures an SDK-owned Mozilla HTTPS or HTTP/3 listener.
// CertificateFile contains the PEM leaf and optional intermediate chain;
// PrivateKeyFile contains its matching private key. The validated pair is
// loaded once per listener unless RealityFile supplies its identity. MaxConnections includes
// incomplete handshakes and defaults to 256.
type ServerHTTPSConfig struct {
	// Sender-side settings on SDK-owned listeners. Empty or auto retains defaults.
	TCPCongestion   string // ServeHTTPSContext only. Use a raw TCP listener.
	QUICCongestion  string // ServeHTTP3Context only.
	RealityFile     string // Experimental v1 server file, exclusive with a PKI key pair.
	CertificateFile string
	PrivateKeyFile  string
	MaxConnections  int
}

// ServeHTTPSContext takes ownership of listener, including on failure, and
// serves H2 and HTTP/1.1 over native Mozilla NSS. It supports WSS, XHTTP and
// SDK-enabled UDP-over-HTTPS through the same handler. It does not serve
// HTTP/3 and does not fall back to Go TLS in a non-native build.
// Cancel ctx to drain active connections and stop the listener. Restart the
// service to load a changed certificate. The host may also use ServeHTTP
// directly if it owns a separate, authenticated TLS 1.3 HTTP listener.
func (s *Server) ServeHTTPSContext(ctx context.Context, listener net.Listener, config ServerHTTPSConfig) error {
	if listener == nil {
		return errors.New("SDK HTTPS listener is nil")
	}
	defer listener.Close()
	if s == nil || s.core == nil || ctx == nil {
		return errors.New("SDK HTTPS server is nil")
	}
	if !buildinfo.NSSAvailable {
		return errors.New("Mozilla NSS server backend is unavailable")
	}
	if config.MaxConnections < 0 {
		return errors.New("negative SDK HTTPS connection limit")
	}
	if config.MaxConnections == 0 {
		config.MaxConnections = 256
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}
	var cfg *reality.Server
	if config.RealityFile != "" {
		if config.CertificateFile != "" || config.PrivateKeyFile != "" {
			return reality.ErrConfig
		}
		var err error
		cfg, err = reality.LoadServerWithCache(config.RealityFile, s.replay)
		if err != nil {
			return err
		}
	} else {
		store, err := tlsidentity.NewCertificateStoreWithValidator(config.CertificateFile, config.PrivateKeyFile, nsstls.ValidateServerCertificate)
		if err != nil {
			return err
		}
		tlsConfig.NextProtos = append(tlsConfig.NextProtos, "http/1.1")
		tlsConfig.GetCertificate = store.Get
	}
	if err := congestion.ValidateTCP(config.TCPCongestion); err != nil {
		return err
	}
	if err := congestion.ApplyTCP(listener, config.TCPCongestion); err != nil {
		return err
	}
	server := &http.Server{
		Handler:           s,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	serve, err := tunnel.PrepareMozillaTCP(ctx, server, listener, tlsConfig.Clone(), config.MaxConnections, cfg)
	if err != nil {
		return err
	}
	err = serve()
	if errors.Is(err, tunnel.ErrMozillaTCPShutdown) {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	if err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return errors.New("SDK HTTPS listener stopped unexpectedly")
	}
	return err
}

// ServeHTTP3Context owns and closes socket even on failure. It uses Mozilla
// Neqo with the same handler as ServeHTTPSContext, never a Go QUIC fallback.
// MaxConnections counts pending handshakes, defaults to 256 and is capped
// at 512. The socket may bind a concrete address or a wildcard UDP address.
func (s *Server) ServeHTTP3Context(ctx context.Context, socket net.PacketConn, config ServerHTTPSConfig) error {
	if socket == nil {
		return errors.New("SDK HTTP/3 socket is nil")
	}
	defer socket.Close()
	if config.RealityFile != "" && (config.CertificateFile != "" || config.PrivateKeyFile != "") {
		return reality.ErrConfig
	}
	if s == nil || s.core == nil || ctx == nil || config.MaxConnections < 0 {
		return errors.New("invalid SDK HTTP/3 server configuration")
	}
	if !neqo.Available || !buildinfo.NSSAvailable {
		return neqo.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if config.MaxConnections == 0 {
		config.MaxConnections = 256
	}
	var err error
	if config.RealityFile != "" {
		if !nsstls.RealityQUICAvailable() {
			return reality.ErrUnavailable
		}
		identity, loadErr := reality.LoadServerWithCache(config.RealityFile, s.replay)
		if loadErr != nil {
			return loadErr
		}
		err = neqo.ServeRealityHTTP3(ctx, socket, identity, config.MaxConnections, config.QUICCongestion, s)
	} else {
		store, loadErr := tlsidentity.NewCertificateStoreWithValidator(config.CertificateFile, config.PrivateKeyFile, nsstls.ValidateServerCertificate)
		if loadErr != nil {
			return loadErr
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, GetCertificate: store.Get}
		err = neqo.ServeHTTP3(ctx, socket, cfg, config.MaxConnections, config.QUICCongestion, s)
	}
	if errors.Is(err, neqo.ErrServerShutdown) {
		return err
	}
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return nil
	}
	return err
}
