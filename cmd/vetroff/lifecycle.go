package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/tunnel"
	"golang.org/x/net/http2"
	"golang.org/x/net/netutil"
)

var errNativeShutdown = errors.New("NSS TCP connection shutdown timed out")

// serveListeners owns both listeners and treats an unexpected carrier failure
// as a server failure. Cancellation interrupts active tunnels, then allows a
// bounded period for handlers and accounting to finish before forcing close.
func serveListeners(parent context.Context, server *http.Server, handler *tunnel.Server,
	listener net.Listener, udp net.PacketConn, limit int) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer listener.Close()
	if udp != nil {
		defer udp.Close()
	}
	if limit < 1 || server.TLSConfig == nil {
		return errors.New("invalid server connection limit or TLS configuration")
	}
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	results := make(chan error, 2)
	count := 1
	config := server.TLSConfig.Clone()
	if buildinfo.NSSAvailable {
		serve, err := prepareMozillaTCP(ctx, server, listener, config, limit)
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
		go func() { results <- handler.ServeHTTP3(ctx, udp, config, limit) }()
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
	if errors.Is(first, errNativeShutdown) {
		shutdownErr = first
	}
	for count > 0 {
		select {
		case err := <-results:
			count--
			if errors.Is(err, errNativeShutdown) {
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

type nativeTLSContextKey struct{}

// nativeHTTP1Listener hands only completed NSS TLS connections to net/http.
// Its close also unblocks the underlying TCP accept, including a full limit.
type nativeHTTP1Listener struct {
	source net.Listener
	conns  chan net.Conn
	done   chan struct{}
	once   sync.Once
	err    error
}

func (l *nativeHTTP1Listener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case c := <-l.conns:
		return c, nil
	}
}

func (l *nativeHTTP1Listener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.err = l.source.Close()
	})
	return l.err
}

func (l *nativeHTTP1Listener) Addr() net.Addr { return l.source.Addr() }

// nativeTrackedSocket signals final socket close even after HTTP/1.1 hijack.
// It also owns the release of the original limited listener's connection slot.
type nativeTrackedSocket struct {
	net.Conn
	done chan struct{}
	once sync.Once
	err  error
}

func (c *nativeTrackedSocket) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		close(c.done)
	})
	return c.err
}

type nativeTLSState interface {
	ConnectionState() tls.ConnectionState
}

// prepareMozillaTCP configures the one shared HTTP/2 server before starting
// goroutines. NSS alone performs TCP TLS handshakes; authenticated ALPN
// dispatches to H2 ServeConn or the H1 server on an already secure connection.
func prepareMozillaTCP(parent context.Context, server *http.Server, listener net.Listener, config *tls.Config, limit int) (func() error, error) {
	if config.MinVersion != tls.VersionTLS13 || config.MaxVersion != tls.VersionTLS13 ||
		config.GetCertificate == nil || config.GetConfigForClient != nil || config.ClientAuth != tls.NoClientCert {
		return nil, errors.New("unsupported NSS server TLS configuration")
	}
	h2 := &http2.Server{}
	if err := http2.ConfigureServer(server, h2); err != nil {
		return nil, err
	}
	// The H1 listener must not auto-promote a connection to cleartext H2.
	// H2 is served explicitly below after a native TLS handshake.
	server.Protocols = new(http.Protocols)
	server.Protocols.SetHTTP1(true)
	handler := server.Handler
	if handler == nil {
		handler = http.DefaultServeMux
	}
	connContext := server.ConnContext
	server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if connContext != nil {
			ctx = connContext(ctx, c)
		}
		if secure, ok := c.(nativeTLSState); ok {
			state := secure.ConnectionState()
			if state.HandshakeComplete && state.Version == tls.VersionTLS13 {
				ctx = context.WithValue(ctx, nativeTLSContextKey{}, state)
			}
		}
		return ctx
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// net/http obtains Request.TLS only from *tls.Conn. For H1 we
		// publish NSS's actual verified handshake state from ConnContext,
		// never from a client-supplied HTTP header.
		if state, ok := r.Context().Value(nativeTLSContextKey{}).(tls.ConnectionState); ok {
			r.TLS = &state
		}
		handler.ServeHTTP(w, r)
	})
	h1 := &nativeHTTP1Listener{
		source: netutil.LimitListener(listener, limit),
		conns:  make(chan net.Conn),
		done:   make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(parent)
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	return func() error {
		defer cancel()
		defer h1.Close()
		stopAccept := context.AfterFunc(ctx, func() { _ = h1.Close() })
		defer stopAccept()
		force, forceClose := context.WithCancel(context.Background())
		defer forceClose()
		h1Done := make(chan error, 1)
		go func() { h1Done <- server.Serve(h1) }()
		var workers sync.WaitGroup
		var acceptErr error
		for {
			raw, err := h1.source.Accept()
			if err != nil {
				acceptErr = err
				break
			}
			if ctx.Err() != nil {
				_ = raw.Close()
				break
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				tracked := &nativeTrackedSocket{Conn: raw, done: make(chan struct{})}
				defer tracked.Close()
				stopForce := context.AfterFunc(force, func() { _ = tracked.Close() })
				defer stopForce()
				// The static store atomically selects the current validated
				// pair. There is no Go TLS handshake or dynamic SNI selector.
				certificate, err := config.GetCertificate(nil)
				if err != nil {
					return
				}
				secure, err := nsstls.AcceptTLSContext(ctx, tracked, certificate, config.NextProtos)
				if err != nil {
					return
				}
				defer secure.Close()
				state := secure.(nativeTLSState).ConnectionState()
				switch state.NegotiatedProtocol {
				case "h2":
					if ctx.Err() == nil {
						h2.ServeConn(secure, &http2.ServeConnOpts{Context: ctx, BaseConfig: server, Handler: handler})
					}
				case "http/1.1", "":
					select {
					case <-ctx.Done():
						return
					case <-h1.done:
						return
					case h1.conns <- secure:
					}
					// net/http (or the hijacked WebSocket) now owns the
					// secure connection. Wait until it closes the raw socket.
					<-tracked.done
				}
			}()
		}
		cancel()
		_ = h1.Close()
		// Let request contexts, GOAWAY and H1 Shutdown drain first. The
		// second context force-closes unfinished handshakes/H2/hijacks,
		// including connections net/http.Server.Close cannot track.
		drain, stopDrain := context.WithTimeout(context.Background(), 4*time.Second)
		defer stopDrain()
		stopForce := context.AfterFunc(drain, forceClose)
		defer stopForce()
		if err := server.Shutdown(drain); err != nil {
			forceClose()
			_ = server.Close()
		}
		select {
		case err := <-h1Done:
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				acceptErr = err
			}
		case <-drain.Done():
			forceClose()
		}
		done := make(chan struct{})
		go func() { workers.Wait(); close(done) }()
		select {
		case <-done:
		case <-drain.Done():
			forceClose()
			select {
			case <-done:
			case <-time.After(500 * time.Millisecond):
				return errNativeShutdown
			}
		}
		return acceptErr
	}, nil
}
