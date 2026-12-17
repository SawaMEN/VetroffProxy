package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/tunnel"
	"golang.org/x/net/netutil"
)

// serveListeners owns both listeners and treats an unexpected carrier failure
// as a server failure. Cancellation interrupts active tunnels, then allows a
// bounded period for handlers and accounting to finish before forcing close.
func serveListeners(parent context.Context, server *http.Server, handler *tunnel.Server,
	listener net.Listener, udp net.PacketConn, limit int) error {
	return serveWithIdentity(parent, server, handler, listener, udp, limit, nil)
}

func serveWithIdentity(parent context.Context, server *http.Server, handler *tunnel.Server, listener net.Listener, udp net.PacketConn, limit int, cfg *reality.Server) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer listener.Close()
	if udp != nil {
		defer udp.Close()
	}
	if cfg != nil && (!nsstls.RealityAvailable() || (udp != nil && (!neqo.Available || !nsstls.RealityQUICAvailable()))) {
		return reality.ErrConfig
	}
	if limit < 1 || server.TLSConfig == nil {
		return errors.New("invalid server connection limit or TLS configuration")
	}
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	results := make(chan error, 2)
	count := 1
	config := server.TLSConfig.Clone()
	if buildinfo.NSSAvailable {
		serve, err := tunnel.PrepareMozillaTCPWithReality(ctx, server, listener, config, limit, cfg)
		if err != nil {
			return err
		}
		go func() { results <- serve() }()
	} else {
		// Non-native builds still support legacy Go TCP TLS until the
		// Mozilla runtime is available on all supported platforms.
		go func() { results <- server.ServeTLS(netutil.LimitListener(listener, limit), "", "") }()
	}
	if udp != nil {
		count++
		go func() {
			if cfg != nil {
				results <- neqo.ServeRealityHTTP3(ctx, udp, cfg, limit, handler)
			} else {
				results <- handler.ServeHTTP3(ctx, udp, config, limit)
			}
		}()
	}
	var first error
	select {
	case <-parent.Done():
	case first = <-results:
		count--
	}
	cancel()
	deadline, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	// The native dispatcher owns shutdown for H1, H2 and hijacked sockets.
	if !buildinfo.NSSAvailable {
		if err := server.Shutdown(deadline); err != nil {
			_ = server.Close()
		}
	}
	var shutdownErr error
	if errors.Is(first, tunnel.ErrMozillaTCPShutdown) || errors.Is(first, neqo.ErrServerShutdown) {
		shutdownErr = first
	}
	for count > 0 {
		select {
		case err := <-results:
			count--
			if errors.Is(err, tunnel.ErrMozillaTCPShutdown) || errors.Is(err, neqo.ErrServerShutdown) {
				shutdownErr = err
			}
		case <-deadline.Done():
			return errors.New("server shutdown timed out")
		}
	}
	if shutdownErr != nil {
		return shutdownErr
	}
	if parent.Err() != nil {
		return nil
	}
	if first == nil || errors.Is(first, http.ErrServerClosed) || errors.Is(first, net.ErrClosed) {
		return errors.New("server listener stopped unexpectedly")
	}
	return first
}

func serverTLS(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"}, GetCertificate: get}
}

// newServerCertificateStore is shared by startup and check-config. A native
// build must reject a pair that NSS cannot import, including during reload.
func newServerCertificateStore(cert, key string) (*tlsidentity.CertificateStore, error) {
	if buildinfo.NSSAvailable {
		return tlsidentity.NewCertificateStoreWithValidator(cert, key, nsstls.ValidateServerCertificate)
	}
	return tlsidentity.NewCertificateStore(cert, key)
}
