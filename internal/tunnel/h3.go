//go:build !mozilla

package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/h2profile"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/quicsender"
	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

// Portable builds can also link NSS and Neqo. A native failure is final.
func retryableBondH3(err error) bool {
	var h3 *http3.Error
	return neqo.RetryableReset(err) || errors.As(err, &h3) && (h3.ErrorCode == http3.ErrCodeInternalError ||
		h3.ErrorCode == http3.ErrCodeRequestCanceled || h3.ErrorCode == http3.ErrCodeRequestRejected ||
		h3.ErrorCode == http3.ErrCodeRequestIncomplete)
}

func makeTLStransport(backend string, config *tls.Config, receiveProfile, clientProfile string, dial contextDial) (tlsTransport, error) {
	switch backend {
	case "nss":
		return nsstls.NewTransportWithDialer(config, receiveProfile, clientProfile, dial)
	case "go":
		return newGoTransportWithProfile(config, receiveProfile, dial)
	default:
		return nil, errors.New("unknown TLS backend")
	}
}

func makeH3Transport(mode, backend string, config *tls.Config, clientProfile string, quic quicSettings, dial contextDial) (tlsTransport, error) {
	if quic.backend == "neqo" {
		return newNeqoTransport(mode, backend, config, clientProfile, quic, dial)
	}
	if backend != "go" {
		return nil, i18n.Error("HTTP/3 requires a compiled QUIC backend matching the TLS policy")
	}
	if err := congestion.ValidateQUIC(quic.quicCC, "quic-go"); err != nil {
		return nil, err
	}
	if quic.quicCC == "prague" && dial != nil {
		return nil, errors.New("Prague requires a native ECN-capable UDP socket")
	}
	var selected tlsTransport
	if quic.fallback {
		selected = newGoH3Fallback(config, quic, dial)
	} else {
		selected = newH3ConnectTransport(config, quic.timeout, quic.quicCC, dial)
		if quic.status != nil {
			selected = observedTransport{tlsTransport: selected, status: quic.status, route: "h3"}
		}
	}
	if mode == "h3-post" {
		selected = postTransport{tlsTransport: selected, host: config.ServerName}
	}
	return selected, nil
}

func quicConfig(cc string) *quic.Config {
	algorithm := quic.CongestionControlNewReno
	if cc == "prague" {
		algorithm = quic.CongestionControlPrague
	}
	return &quic.Config{CongestionControl: algorithm,
		HandshakeIdleTimeout: 10 * time.Second, MaxIdleTimeout: 90 * time.Second,
		MaxIncomingStreams: 32, MaxIncomingUniStreams: 8,
		InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 512 << 10,
		InitialConnectionReceiveWindow: 1 << 20, MaxConnectionReceiveWindow: 8 << 20,
		Allow0RTT: false,
	}
}

// Adapt the host's connected UDP socket to the single-peer packet transport.
type connectedPackets struct{ net.Conn }

func (c connectedPackets) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, err := c.Read(buf)
	return n, c.RemoteAddr(), err
}
func (c connectedPackets) WriteTo(buf []byte, addr net.Addr) (int, error) {
	if addr == nil || addr.String() != c.RemoteAddr().String() {
		return 0, errors.New("connected UDP peer changed")
	}
	return c.Write(buf)
}

func dialQUIC(ctx context.Context, addr string, cfg *tls.Config, qcfg *quic.Config, dial contextDial) (*quic.Conn, error) {
	if dial == nil {
		return quic.DialAddr(ctx, addr, cfg, qcfg)
	}
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		cfg = cfg.Clone()
		cfg.ServerName = host
	}
	udp, err := dial(ctx, "udp", addr)
	if err != nil {
		if udp != nil {
			_ = udp.Close()
		}
		return nil, err
	}
	if udp == nil {
		return nil, errors.New("UDP dialer returned no socket")
	}
	if udp.RemoteAddr() == nil || udp.RemoteAddr().Network() != "udp" || udp.LocalAddr() == nil {
		_ = udp.Close()
		return nil, errors.New("expected a connected UDP carrier")
	}
	conn, err := quic.Dial(ctx, connectedPackets{udp}, udp.RemoteAddr(), cfg, qcfg)
	if err != nil {
		_ = udp.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() { _ = udp.Close() })
	return conn, nil
}

func newH3ConnectTransport(config *tls.Config, timeout time.Duration, cc string, dial contextDial) tlsTransport {
	cfg := config.Clone()
	cfg.NextProtos = []string{http3.NextProtoH3}
	recovery := &h3RecoveryTransport{newPool: func() h3Pool {
		t := &http3.Transport{TLSClientConfig: cfg.Clone(), QUICConfig: quicConfig(cc), DisableCompression: true, MaxResponseHeaderBytes: 32 << 10}
		// Complete verified TLS before credentials; each connection owns UDP.
		t.Dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
			}
			conn, err := dialQUIC(ctx, addr, tlsCfg, qCfg, dial)
			if err == nil {
				quicsender.Apply(conn, cc)
			}
			return conn, err
		}
		return t
	}}
	return recovery
}

func (s *Server) ServeHTTP3(ctx context.Context, packetConn net.PacketConn, config *tls.Config, maxConnections int) error {
	if neqo.Available {
		return neqo.ServeHTTP3(ctx, packetConn, config, maxConnections, s.QUICCongestion, s)
	}
	if err := congestion.ValidateQUIC(s.QUICCongestion, "quic-go"); err != nil {
		return err
	}
	if maxConnections < 1 {
		return errors.New("invalid HTTP/3 connection limit")
	}
	var active atomic.Int64
	transport := &quic.Transport{Conn: packetConn,
		VerifySourceAddress: func(net.Addr) bool { return active.Load() >= int64(maxConnections/2) },
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			if active.Add(1) > int64(maxConnections) {
				active.Add(-1)
				return nil, errors.New("HTTP/3 server busy")
			}
			context.AfterFunc(ctx, func() { active.Add(-1) })
			return ctx, nil
		},
	}
	defer transport.Close()
	cfg := config.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.NextProtos = []string{http3.NextProtoH3}
	listener, err := transport.ListenEarly(cfg, quicConfig(s.QUICCongestion))
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http3.Server{ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
		quicsender.Apply(conn, s.QUICCongestion)
		return ctx
	}, Handler: s, MaxHeaderBytes: 32 << 10, IdleTimeout: 90 * time.Second}
	defer server.Close()
	stop := context.AfterFunc(ctx, func() { server.Close(); listener.Close() })
	defer stop()
	err = server.ServeListener(listener)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func newGoTransportWithProfile(config *tls.Config, profile string, dial contextDial) (tlsTransport, error) {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	t := &http.Transport{
		Protocols: protocols,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialGoH2(ctx, network, addr, config, dial)
		},
		TLSClientConfig:   config.Clone(),
		DialContext:       dial,
		ForceAttemptHTTP2: true, DisableCompression: true,
		MaxIdleConns: 64, MaxIdleConnsPerHost: 16,
		IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
	}
	if err := h2profile.Configure(t, profile); err != nil {
		return nil, err
	}
	return t, nil
}

// The default net/http transport can otherwise fall back to HTTP/1.1. Require
// h2 before sending any proxy authorization, matching the NSS backend policy.
func dialGoH2(ctx context.Context, network, addr string, config *tls.Config, dial contextDial) (net.Conn, error) {
	raw, err := dial(ctx, network, addr)
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("outer dialer returned a nil connection")
	}
	cfg := config.Clone()
	cfg.NextProtos = []string{"h2"}
	if cfg.ServerName == "" {
		cfg.ServerName, _, err = net.SplitHostPort(addr)
		if err != nil {
			raw.Close()
			return nil, err
		}
	}
	secure := tls.Client(raw, cfg)
	handshake, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := secure.HandshakeContext(handshake); err != nil {
		raw.Close()
		return nil, err
	}
	if secure.ConnectionState().NegotiatedProtocol != "h2" {
		raw.Close()
		return nil, errH2Required
	}
	return secure, nil
}
