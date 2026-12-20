package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"github.com/SawaMEN/VetroffProxy/internal/access"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/browserprofile"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/enginestatus"
	"github.com/SawaMEN/VetroffProxy/internal/h2profile"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
	"github.com/coder/websocket"
	"golang.org/x/net/http2"
)

const postPath = "/.well-known/vetroff-stream-v1"
const wsPath = "/.well-known/vetroff-ws-v1"
const targetHeader = "X-Vetroff-Target"

var errWSHandshake = i18n.Error("native WebSocket handshake rejected")

func normalizeNativeTransport(mode string) (string, error) {
	if mode == "" {
		mode = "h2-connect"
	}
	if mode != "h2-connect" && mode != "h2-post" && mode != "wss" && !isH3Transport(mode) && !xhttp.IsMode(mode) {
		return "", i18n.Error("unknown native transport (choose h2-connect, h2-post, h3-post, h3-connect, wss, xhttp-stream-one, xhttp-stream-up or xhttp-packet-up)")
	}
	return mode, nil
}

// SetTransport selects an explicit, native transport before serving or bond.
// Authentication, discovery and bonded RPCs use the same selected transport.
// No external proxy executable or automatic downgrade is involved.
func (c *Client) SetTransport(mode string) error {
	mode, err := normalizeNativeTransport(mode)
	if err != nil {
		return err
	}
	if c.bondClient != nil || c.bondDiscovery != nil {
		return i18n.Error("configure transport before enabling bond")
	}
	old := c.nativeTransport
	c.nativeTransport = mode
	if err := c.SetTLSBackend(c.backend); err != nil {
		c.nativeTransport = old
		return err
	}
	return nil
}

// MozillaProfiles separates the TCP/H2 options from Neqo connection parameters.
type MozillaProfiles struct {
	TLS, HTTP2 string
	QUIC       string
}

// ConfigureMozillaTransport installs NSS or Neqo in one configuration step.
// Like the individual setters it must run before serving or enabling Bond.
// No intermediate Go HTTP/3 transport is constructed, and a failed native
// setup preserves the previously configured transport and trust policy.
func (c *Client) ConfigureMozillaTransport(mode, serverName, pin, clientProfile, receiveProfile string, h2Fallback bool, timeout time.Duration) error {
	return c.ConfigureMozillaProfiles(mode, serverName, pin, MozillaProfiles{TLS: clientProfile, HTTP2: receiveProfile}, h2Fallback, timeout)
}

func (c *Client) ConfigureMozillaProfiles(mode, serverName, pin string, profiles MozillaProfiles, h2Fallback bool, timeout time.Duration) error {
	clientProfile, receiveProfile := profiles.TLS, profiles.HTTP2
	if c.managed != nil || c.bondClient != nil || c.bondDiscovery != nil {
		return errors.New("configure Mozilla before managed transport or Bond")
	}
	mode, err := normalizeNativeTransport(mode)
	if err != nil {
		return err
	}
	if err := validateQUICHandshakeTimeout(timeout); err != nil {
		return err
	}
	if err := nsstls.ValidateClientProfile(clientProfile); err != nil {
		return err
	}
	if err := h2profile.Validate(receiveProfile); err != nil {
		return err
	}
	if clientProfile == "default" {
		clientProfile = ""
	}
	if receiveProfile == "default" {
		receiveProfile = ""
	}
	identity, err := tlsidentity.Normalize(serverName, pin)
	if err != nil {
		return err
	}
	if pool, ok := c.transport.(*identityPool); ok && len(pool.nodePolicies) != 0 {
		return errors.New("cannot override TLS identity after per-node SPKI pins have been configured")
	}

	quic := quicSettings{status: c.status, profile: profiles.QUIC}
	if isH3Transport(mode) {
		if clientProfile != "" || receiveProfile != "" {
			return errors.New("Neqo HTTP/3 cannot use TCP TLS or HTTP/2 profiles")
		}
		if !neqo.Available {
			return neqo.ErrUnavailable
		}
		quic.backend = "neqo"
		quic.fallback = h2Fallback
		quic.timeout = timeout
	} else if profiles.QUIC != "" || h2Fallback || timeout != 0 {
		return errors.New("QUIC fallback/timeout options require h3-post or h3-connect")
	}
	if !buildinfo.NSSAvailable {
		return errors.New("Mozilla transport requires NSS; Go TLS fallback is not allowed")
	}

	oldMode, oldQUIC, oldIdentity := c.nativeTransport, c.quic, c.identity
	oldClientProfile, oldReceiveProfile := c.tlsClientProfile, c.h2ReceiveProfile
	c.nativeTransport, c.quic, c.identity = mode, quic, identity
	c.tlsClientProfile, c.h2ReceiveProfile = clientProfile, receiveProfile
	if err := c.SetTLSBackend("nss"); err != nil {
		c.nativeTransport, c.quic, c.identity = oldMode, oldQUIC, oldIdentity
		c.tlsClientProfile, c.h2ReceiveProfile = oldClientProfile, oldReceiveProfile
		return err
	}
	return nil
}

func makeNativeTransport(mode, backend string, config *tls.Config, auth string, settings xhttp.Settings, receiveProfile, clientProfile string, quic quicSettings, custom ...contextDial) (tlsTransport, error) {
	if buildinfo.MozillaOnly && backend != "nss" {
		return nil, errors.New("Mozilla build requires NSS")
	}
	if err := nsstls.ValidateClientProfile(clientProfile); err != nil {
		return nil, err
	}
	if browserprofile.IsFirefox(clientProfile) && backend != "nss" {
		return nil, i18n.Error("TLS client profile requires NSS")
	}

	if len(custom) != 0 && custom[0] != nil {
		if (backend != "go" && backend != "nss") || (mode != "" && mode != "h2-connect" && mode != "h2-post") || quic.backend == "neqo" || settings != (xhttp.Settings{}) {
			return nil, errors.New("custom outer dialer requires NSS or legacy Go HTTP/2")
		}
	}
	if (quic.fallback || quic.timeout != 0) && !isH3Transport(mode) {
		return nil, errors.New("QUIC options require an HTTP/3 transport")
	}
	if quic.backend == "neqo" && !isH3Transport(mode) {
		return nil, errors.New("Neqo requires h3-post or h3-connect")
	}
	if mode == "xhttp-stream-one" || mode == "xhttp-stream-up" || mode == "xhttp-packet-up" {
		return newXHTTPTransport(mode, backend, config, auth, settings, receiveProfile, clientProfile)
	}
	if receiveProfile != "" && (mode == "wss" || isH3Transport(mode)) {
		return nil, i18n.Error("HTTP/2 receive profile requires an H2 or XHTTP transport")
	}
	if settings != (xhttp.Settings{}) {
		return nil, xhttp.ErrSettings
	}
	if isH3Transport(mode) {
		if quic.backend == "neqo" {
			if backend != "nss" || clientProfile != "" {
				return nil, errors.New("Neqo requires NSS and cannot use the TCP Firefox TLS profile")
			}
			timeout := quic.timeout
			if timeout == 0 {
				timeout = 2 * time.Second
			}
			transport, err := neqo.NewTransport(neqo.Config{TLS: config, HandshakeTimeout: timeout, BrowserProfile: quic.profile})
			if err != nil {
				return nil, err
			}
			var selected tlsTransport = transport
			if !quic.fallback && quic.status != nil {
				selected = observedTransport{tlsTransport: transport, status: quic.status, route: "h3"}
			}
			if quic.fallback {
				receive, client := nativeH2FallbackProfiles(buildinfo.Current().NSSVersion)
				if quic.profile != "" {
					receive, client = quic.profile, quic.profile
				}
				h2, err := makeTLStransport("nss", config, receive, client)
				if err != nil {
					transport.CloseIdleConnections()
					return nil, err
				}
				selected = &neqoFallbackTransport{h3: transport, h2: h2, h3Selector: h3Selector{status: quic.status}}
			}
			if mode == "h3-connect" {
				return selected, nil
			}
			return postTransport{tlsTransport: selected, host: config.ServerName}, nil
		}
		if backend != "go" || compatibility.h3 == nil {
			return nil, i18n.Error("HTTP/3 requires a compiled QUIC backend matching the TLS policy")
		}
		return compatibility.h3(mode, config, quic), nil
	}
	if mode == "wss" {
		return newWSSTransport(backend, config, auth, clientProfile)
	}
	t, err := makeTLStransport(backend, config, receiveProfile, clientProfile, custom...)
	if err != nil {
		return nil, err
	}
	if quic.status != nil && (mode == "h2-connect" || mode == "h2-post") {
		t = observedTransport{tlsTransport: t, status: quic.status, route: "h2"}
	}
	if mode == "h2-post" {
		return postTransport{tlsTransport: t, host: config.ServerName}, nil
	}
	return t, nil
}

// nativeH2FallbackProfiles keeps the measured preset tied to its exact NSS
// version. A newer native NSS must use its own defaults, not Go TLS.
func nativeH2FallbackProfiles(nssVersion string) (receive, client string) {
	if nssVersion == nsstls.DefaultProfileNSSVersion {
		return h2profile.Firefox162, nsstls.Firefox162
	}
	return "", ""
}

// observedTransport reports direct H2 and H3 selections. It only
// records fixed local route codes; it never inspects or copies the request.
type observedTransport struct {
	tlsTransport
	status *enginestatus.Recorder
	route  string
}

func (t observedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.status.Route(t.route, "direct")
	return t.tlsTransport.RoundTrip(r)
}

type postTransport struct {
	tlsTransport
	host string
}

// Forward network notifications through the HTTP/3-to-POST adapter.
func (t postTransport) NetworkChanged() {
	if notifier, ok := t.tlsTransport.(interface{ NetworkChanged() }); ok {
		notifier.NetworkChanged()
	} else {
		t.tlsTransport.CloseIdleConnections()
	}
}

func (t postTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodConnect {
		r = r.Clone(r.Context())
		if r.Header == nil {
			r.Header = make(http.Header)
		}
		u := *r.URL
		u.Path = postPath
		r.URL = &u
		r.Method = http.MethodPost
		r.Header.Set(targetHeader, r.Host)
		r.Host = r.URL.Host
		if t.host != "" {
			r.Host = t.host
		}
		r.Header.Set("Content-Type", "application/octet-stream")
	}
	return t.tlsTransport.RoundTrip(r)
}

type wssTransport struct {
	*http2.Transport
	outer *http.Transport
}

func (t *wssTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.Transport.RoundTrip(withCarrierSetupContext(r))
}

func (t *wssTransport) CloseIdleConnections() {
	t.Transport.CloseIdleConnections()
	t.outer.CloseIdleConnections()
}

func newWSSTransport(backend string, config *tls.Config, auth, clientProfile string) (tlsTransport, error) {
	if backend != "nss" && (backend != "go" || compatibility.h2 == nil) {
		return nil, errors.New("unsupported WebSocket TLS backend")
	}
	// Validate the build now, rather than silently switching away from NSS later.
	if backend == "nss" {
		probe, err := nsstls.NewTransportWithProfiles(config, "", clientProfile)
		if err != nil {
			return nil, err
		}
		probe.CloseIdleConnections()
	}
	cfg := config.Clone()
	cfg.NextProtos = []string{"http/1.1"}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	outer := &http.Transport{Protocols: protocols, TLSClientConfig: cfg, DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second}
	if backend == "nss" {
		outer.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nsstls.DialTLSContextWithProfile(ctx, network, addr, cfg, clientProfile)
		}
	}
	client := &http.Client{Transport: outer, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	h2 := &http2.Transport{TLSClientConfig: config.Clone(), DisableCompression: true, IdleConnTimeout: 90 * time.Second}
	h2.DialTLSContext = func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		ctx, finish := carrierDialContext(ctx)
		defer finish()
		u := url.URL{Scheme: "wss", Host: addr, Path: wsPath}
		header := make(http.Header)
		header.Set("Proxy-Authorization", auth)
		conn, resp, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{HTTPClient: client, HTTPHeader: header, Host: cfg.ServerName, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			if resp != nil {
				return nil, errors.Join(errWSHandshake, err)
			}
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			_ = conn.CloseNow()
			return nil, err
		}
		// The HTTP/2 transport owns the socket after setup; the dial context must
		// not become the lifetime of a shared, multiplexed connection.
		return wsSocket(conn), nil
	}
	return &wssTransport{Transport: h2, outer: outer}, nil
}

// WebSocket messages are bounded independently of HTTP/2 DATA framing.
type wsConn struct {
	net.Conn
	ws *websocket.Conn
}

func (c wsConn) Close() error {
	// Abort network I/O first, then let NetConn stop deadline timers and release
	// its read/write contexts without waiting for a peer close handshake.
	err := c.ws.CloseNow()
	_ = c.Conn.Close()
	return err
}

func (c wsConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := c.Conn.Write(p[:min(len(p), 32<<10)])
		total += n
		p = p[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, net.ErrClosed
		}
	}
	return total, nil
}
func wsSocket(c *websocket.Conn) net.Conn {
	n := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
	c.SetReadLimit(64 << 10)
	return wsConn{Conn: n, ws: c}
}

func (s *Server) serveWSS(w http.ResponseWriter, r *http.Request) {
	limit := s.MaxTunnels
	if limit <= 0 {
		limit = 256
	}
	if s.activeWebSockets.Add(1) > int64(limit) {
		s.activeWebSockets.Add(-1)
		http.Error(w, "server busy", 503)
		return
	}
	defer s.activeWebSockets.Add(-1)
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	stop := context.AfterFunc(access.Scope(r.Context()), func() { conn.CloseNow() })
	defer stop()
	inner := &http2.Server{MaxConcurrentStreams: 32, MaxUploadBufferPerConnection: 1 << 20, MaxUploadBufferPerStream: 64 << 10, IdleTimeout: 90 * time.Second}
	inner.ServeConn(wsSocket(conn), &http2.ServeConnOpts{Context: access.Scope(r.Context()), BaseConfig: &http.Server{MaxHeaderBytes: 32 << 10}, Handler: s})
}

func basicAuth(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// Mozilla NSS supplies the outer TLS handshake; Go supplies the HTTP/2 framing.
// The inner connection is plaintext HTTP/2 inside the verified HTTPS carrier.
func newXHTTPTransport(mode, backend string, config *tls.Config, auth string, settings xhttp.Settings, receiveProfile, clientProfile string) (tlsTransport, error) {
	outer, err := makeTLStransport(backend, config, receiveProfile, clientProfile)
	if err != nil {
		return nil, err
	}
	return newXHTTPWithOuter(mode, config, auth, settings, outer), nil
}
func newXHTTPWithOuter(mode string, config *tls.Config, auth string, settings xhttp.Settings, outer tlsTransport) tlsTransport {
	inner := &http2.Transport{TLSClientConfig: config.Clone(), DisableCompression: true, IdleConnTimeout: 90 * time.Second}
	t := &xhttpTransport{Transport: inner, outer: outer, carriers: make(map[net.Conn]bool)}
	inner.DialTLSContext = func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		ctx, finish := carrierDialContext(ctx)
		defer finish()
		t.mu.Lock()
		generation := t.generation
		t.mu.Unlock()
		conn, err := xhttp.DialWithSettings(ctx, outer, "https://"+addr, mode, auth, config.ServerName, settings)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		t.mu.Lock()
		if (t.draining || generation != t.generation) && t.active == 0 {
			t.mu.Unlock()
			conn.Close()
			return nil, net.ErrClosed
		}
		t.carriers[conn] = true
		t.mu.Unlock()
		return &trackedCarrier{Conn: conn, owner: t}, nil
	}
	return t
}

type xhttpTransport struct {
	*http2.Transport
	outer      tlsTransport
	mu         sync.Mutex
	active     int
	draining   bool
	generation uint64 // retires in-flight dials even after the idle map is drained
	carriers   map[net.Conn]bool
}
type trackedCarrier struct {
	net.Conn
	owner *xhttpTransport
}

func (c *trackedCarrier) Close() error {
	err := c.Conn.Close()
	c.owner.mu.Lock()
	delete(c.owner.carriers, c.Conn)
	c.owner.mu.Unlock()
	return err
}
func (t *xhttpTransport) closeDrainedLocked() {
	if !t.draining || t.active != 0 {
		return
	}
	for conn := range t.carriers {
		_ = conn.Close()
		delete(t.carriers, conn)
	}
	t.draining = false
}
func (t *xhttpTransport) CloseIdleConnections() {
	// A carrier stays an active outer request while its inner HTTP/2 is idle.
	// Retire it after its last inner body is released, preserving active streams.
	t.mu.Lock()
	t.generation++
	t.draining = true
	t.closeDrainedLocked()
	t.mu.Unlock()
	t.Transport.CloseIdleConnections()
	t.outer.CloseIdleConnections()
}
func (t *xhttpTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.mu.Lock()
	t.active++
	t.mu.Unlock()
	release := func() { t.mu.Lock(); t.active--; t.closeDrainedLocked(); t.mu.Unlock() }
	resp, err := t.Transport.RoundTrip(withCarrierSetupContext(r))
	if err != nil {
		release()
		return nil, err
	}
	resp.Body = &carrierBody{ReadCloser: resp.Body, release: release}
	return resp, nil
}

type carrierBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *carrierBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.once.Do(b.release)
	}
	return n, err
}
func (b *carrierBody) Close() error { err := b.ReadCloser.Close(); b.once.Do(b.release); return err }
func (s *Server) serveXHTTP(w http.ResponseWriter, r *http.Request) {
	s.xhttpOnce.Do(func() {
		s.xhttpServer = &xhttp.Server{Settings: s.XHTTPSettings, MaxSessions: s.MaxTunnels, Authorized: s.authorized, Owner: func(r *http.Request) string { return access.Owner(r.Context()) }, Lifetime: func(r *http.Request) context.Context { return access.Scope(r.Context()) }, ServeConn: func(conn net.Conn, outer *http.Request) {
			defer conn.Close()
			inner := &http2.Server{MaxConcurrentStreams: 32, MaxUploadBufferPerConnection: 1 << 20, MaxUploadBufferPerStream: 64 << 10, IdleTimeout: 90 * time.Second}
			inner.ServeConn(conn, &http2.ServeConnOpts{Context: access.Scope(outer.Context()), BaseConfig: &http.Server{MaxHeaderBytes: 32 << 10}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.TLS = outer.TLS; s.ServeHTTP(w, r) })})
		}}
	})
	s.xhttpServer.ServeHTTP(w, r)
}

// SetXHTTPSettings applies a common carrier route to every cluster origin.
// Select an XHTTP transport first; call before serving or enabling bond.
func (c *Client) SetXHTTPSettings(path, host string) error {
	if c.bondClient != nil || c.bondDiscovery != nil {
		return i18n.Error("configure transport before enabling bond")
	}
	settings, err := xhttp.Normalize(path, host)
	if err != nil {
		return i18n.Error("invalid XHTTP path or Host")
	}
	if path == "" && host == "" {
		settings = xhttp.Settings{}
	}
	if !xhttp.IsMode(c.nativeTransport) && settings != (xhttp.Settings{}) {
		return i18n.Error("XHTTP settings require an XHTTP transport")
	}
	old := c.xhttpSettings
	c.xhttpSettings = settings
	if err := c.SetTLSBackend(c.backend); err != nil {
		c.xhttpSettings = old
		return err
	}
	return nil
}
