// Package vetroff embeds Vetroff independently of its CLI or any panel.
// This is an experimental API; pin a reviewed commit until a versioned release.
package vetroff

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/SawaMEN/VetroffProxy/internal/access"
	"github.com/SawaMEN/VetroffProxy/internal/egress"
	"net"
	"net/http"
	"sync"
	"syscall"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/authheader"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/enginestatus"
	"github.com/SawaMEN/VetroffProxy/internal/h2profile"
	"github.com/SawaMEN/VetroffProxy/internal/nodeperf"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/stealth"
	"github.com/SawaMEN/VetroffProxy/internal/transportengine"
	"github.com/SawaMEN/VetroffProxy/internal/tunnel"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
)

// ErrSocketProtection indicates a host refused to exempt a carrier from VPN routing.
var ErrSocketProtection = errors.New("carrier socket protection failed")

// RealityConfig contains the client-side identity only.
type RealityConfig = reality.ClientConfig

const ProtocolDraft = buildinfo.ProtocolDraft

// Firefox 162.0.1 settings for the manual and transport-aware selectors.
const HTTP2ReceiveFirefox162 = h2profile.Firefox162
const TLSClientFirefox162 = nsstls.Firefox162
const BrowserProfileFirefox162 = transportengine.BrowserFirefox162

const HTTP2ReceiveFirefox158 = h2profile.Firefox158

// TLSClientFirefox158 opts into measured preferences on NSS 3.130 or 3.135.
const TLSClientFirefox158 = nsstls.Firefox158

// BrowserProfileFirefox158 selects NSS and HTTP/2 settings for H2 and XHTTP, or Neqo receive limits for HTTP/3.
const BrowserProfileFirefox158 = transportengine.BrowserFirefox158

// ErrProtocolNegotiation identifies missing or incompatible wire confirmation.
var ErrProtocolNegotiation = tunnel.ErrProtocolNegotiation

var ErrCapacity = errors.New("vetroff client connection limit reached")

// TransportStatus contains only local aggregate transport counters and fixed codes.
type TransportStatus = enginestatus.Snapshot

// NodeStatus reports bounded passive HTTPS carrier observations per node.
// It contains origin hostnames, not credentials, paths or target addresses.
type NodeStatus = nodeperf.Snapshot

type Credentials struct{ Username, Password string }
type ClientConfig struct {
	// Local sender profiles. Empty and auto keep defaults. These preferences
	// stay on this device and are never exported in a connection link.
	TCPCongestion  string         // H2, WSS, XHTTP, or H2 recovery.
	QUICCongestion string         // H3 or VAT, independently of the inner payload.
	Reality        *RealityConfig // In-memory client identity, mutually exclusive with RealityFile.
	RealityFile    string         // Experimental owner-only v1 client configuration.
	NeckoBundle    string         // Verified Necko distribution; Engine may be necko or auto.
	// RequireProtocolNegotiation opts into strict draft/capability confirmation.
	// False preserves builtin interoperability. Configure both ends explicitly.
	RequireProtocolNegotiation bool

	ServerURL              string
	Credentials            Credentials
	CACertFile             string
	Engine                 string // Empty uses auto on NSS builds, builtin otherwise; Mozilla builds require native TLS for all engines.
	BrowserProfile         string // Local firefox-162 or firefox-158 preset for H2, XHTTP or H3. Requires native Mozilla support.
	TLSBackend             string // Empty selects auto; Mozilla builds reject Go TLS.
	Transport              string // Empty selects h2-connect. "vat" carries Bond over H3/H2 with opt-in UDP.
	QUICBackend            string // Empty selects the engine default; Mozilla builds reject quic-go.
	H3Fallback             string // Empty/none or h2; only before HTTP request dispatch (quic-go or Neqo).
	QUICHandshakeTimeout   time.Duration
	ServerName, SPKIPin    string
	NodePinsFile           string // Owner-only per-origin trust file; configure all explicit nodes.
	XHTTPPath, XHTTPHost   string
	HTTP2ReceiveProfile    string
	TLSClientProfile       string // Local opt-in NSS preferences; empty keeps the default.
	Padding                bool
	AdaptivePadding        bool          // Continuous bounded framing; requires matching server support.
	ProbeKey               string        // 32-byte base64url probe secret; requires strict negotiation.
	AdaptiveFragmentation  bool          // Opt-in inner adaptive-v1 record size variation.
	TrafficShaping         bool          // Bound zero-fill padding to one-eighth of useful bytes.
	TimingJitter           time.Duration // Per-small-record maximum delay (0..5ms); requires adaptive padding.
	EnableUDP              bool          // Experimental datagram API and SOCKS5 UDP; off by default.
	UDPMultiNode           bool          // Pin destination flows to configured UDP exits.
	UDPStreaming           bool          // Opt-in v2 persistent UDP stream; requires EnableUDP.
	ConnectTimeout         time.Duration
	MaxConnections         int // Combined TCP/UDP connections and pending operations; 0 uses 256.
	FallbackServers        []string
	FallbackAttemptTimeout time.Duration
	Balance                string // Empty preserves failover; adaptive enables passive-metric route selection.
	Bond                   bool   // Bond lanes across explicitly trusted servers.
	BondDiscover           bool   // Discover lanes from the primary server.
	BondPipeline           int    // 0 (auto), 4 or 8.

	// ProtectSocket runs synchronously before connecting a physical TCP or
	// UDP socket. The descriptor is borrowed. Return false to block the dial.
	ProtectSocket func(fd int) bool
	// OuterDialContext transfers ownership of a connected TCP or UDP socket
	// to the SDK. Mutually exclusive with ProtectSocket. The host owns DNS.
	OuterDialContext func(context.Context, string, string) (net.Conn, error)
}

// Client is configured at construction and may be shared by concurrent callers.
// Close cancels pending TCP/UDP setup and closes its streams and SOCKS listeners.
type Client struct {
	core           *tunnel.Client
	ctx            context.Context
	cancel         context.CancelFunc
	mu             sync.Mutex
	closed         bool
	pending, limit int
	conns          map[*ownedConn]struct{}
	udpConns       map[*UDPConn]struct{}
	listeners      map[net.Listener]struct{}
}

func NewClient(config ClientConfig) (*Client, error) {
	return newClient(config, false)
}

// applyVAT is shared by SDK construction, preflight and link export.
func (c *ClientConfig) applyVAT() error {
	if c.Transport != "vat" {
		return nil
	}
	if c.RequireProtocolNegotiation || (c.UDPStreaming && !c.EnableUDP) || c.UDPMultiNode ||
		c.Padding || c.AdaptivePadding || c.Balance == "adaptive" ||
		c.Engine == "necko" || c.NeckoBundle != "" || (c.H3Fallback != "" && c.H3Fallback != "h2") ||
		(c.BondDiscover && (len(c.FallbackServers) != 0 || c.NodePinsFile != "")) ||
		(c.FallbackAttemptTimeout != 0 && c.FallbackAttemptTimeout < 100*time.Millisecond) {
		return errors.New("incompatible VAT client settings")
	}
	c.Bond = true
	return nil
}

func newClient(config ClientConfig, validateOnly bool) (*Client, error) {
	if err := config.applyVAT(); err != nil {
		return nil, err
	}
	if (config.Reality != nil || config.RealityFile != "") && (config.NodePinsFile != "" || config.CACertFile != "") {
		return nil, errors.New("REALITY cannot use CA files or node pins")
	}
	// Native distributions use the same fail-closed default engine as the
	// CLI. Preserve the SDK's documented default H2 transport; automatic
	// H3 discovery still requires an explicitly selected auto transport.
	// Host-provided sockets have their own NSS-only selection rules below.
	if config.Engine == "" && config.OuterDialContext == nil && buildinfo.NSSAvailable {
		config.Engine = "auto"
		if config.Transport == "" {
			config.Transport = "h2-connect"
		}
	}
	if config.ProtectSocket != nil {
		if config.OuterDialContext != nil {
			return nil, errors.New("only one carrier socket owner is allowed")
		}
		protect := config.ProtectSocket
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
			ok := false
			if err := raw.Control(func(fd uintptr) { ok = protect(int(fd)) }); err != nil {
				return err
			}
			if !ok {
				return ErrSocketProtection
			}
			return nil
		}}
		config.OuterDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := d.DialContext(ctx, network, address)
			if errors.Is(err, ErrSocketProtection) {
				return nil, ErrSocketProtection
			}
			return conn, err
		}
		if !buildinfo.NSSAvailable && config.Engine == "" && config.NeckoBundle == "" && (config.TLSBackend == "" || config.TLSBackend == "auto") && config.BrowserProfile == "" && config.RealityFile == "" && config.Reality == nil {
			config.TLSBackend = "go"
		}
	}
	if config.OuterDialContext != nil {
		if config.BondDiscover {
			return nil, errors.New("outer dialer requires explicitly configured origins")
		}
		if config.NeckoBundle != "" && (config.Engine == "" || config.Engine == "auto") {
			config.Engine = "necko"
		}
		if config.Transport == "" {
			config.Transport = "h2-connect"
		}
		switch config.Engine {
		case "necko":
			// The verified helper owns TLS and QUIC. The SDK owns only its carriers.
		case "", "builtin", "auto", "mozilla":
			if config.TLSBackend == "go" && !buildinfo.MozillaOnly && config.Engine != "mozilla" {
				config.Engine = "builtin"
			} else {
				if config.TLSBackend != "" && config.TLSBackend != "auto" && config.TLSBackend != "nss" {
					return nil, errors.New("requested outer dialer TLS backend is unavailable")
				}
				config.Engine, config.TLSBackend = "mozilla", "nss"
			}
		default:
			return nil, errors.New("unknown outer dialer engine")
		}
	}
	if err := stealth.ValidateTimingJitter(config.TimingJitter, config.AdaptivePadding); err != nil {
		return nil, err
	}
	if err := stealth.ValidateFragmentation(config.AdaptiveFragmentation, config.AdaptivePadding); err != nil {
		return nil, err
	}
	if err := stealth.ValidateTrafficShaping(config.TrafficShaping, config.AdaptivePadding); err != nil {
		return nil, err
	}
	if err := stealth.ValidateProbeKey(config.ProbeKey, config.RequireProtocolNegotiation); err != nil {
		return nil, err
	}
	if config.MaxConnections < 0 || config.ConnectTimeout < 0 || config.FallbackAttemptTimeout < 0 {
		return nil, errors.New("negative client limit or timeout")
	}
	if config.Bond && config.Transport != "vat" && (config.BondDiscover == (len(config.FallbackServers) > 0)) {
		return nil, errors.New("Bond requires either explicit fallback servers or discovery")
	}
	if config.BondDiscover && !config.Bond || config.Bond && (config.RequireProtocolNegotiation || config.Balance == "adaptive" || config.UDPMultiNode ||
		config.FallbackAttemptTimeout > 0 && config.FallbackAttemptTimeout < 100*time.Millisecond) ||
		(config.BondPipeline != 0 && config.BondPipeline != 4 && config.BondPipeline != 8) {
		return nil, errors.New("invalid bond or UDP combination")
	}
	if config.UDPMultiNode && (!config.UDPStreaming || !config.EnableUDP || len(config.FallbackServers) == 0) {
		return nil, errors.New("UDP multi-node requires streaming UDP and fallback servers")
	}
	if config.UDPStreaming && !config.EnableUDP {
		return nil, errors.New("UDP streaming requires UDP to be enabled")
	}
	core, err := tunnel.NewClient(config.ServerURL, config.Credentials.Username, config.Credentials.Password, config.CACertFile)
	if err != nil {
		return nil, err
	}
	core.RequireProtocolNegotiation = config.RequireProtocolNegotiation

	success := false
	defer func() {
		if !success {
			core.Close()
		}
	}()
	plan, err := transportengine.Resolve(transportengine.Config{
		TCPCongestion: config.TCPCongestion, QUICCongestion: config.QUICCongestion,
		Reality: config.Reality, RealityFile: config.RealityFile, Engine: config.Engine, Transport: config.Transport, NeckoBundle: config.NeckoBundle,
		BrowserProfile:    config.BrowserProfile,
		AutoNeckoExcluded: (config.RequireProtocolNegotiation || !config.Bond && (config.Padding || config.AdaptivePadding)) && !transportengine.NativeHTTPHeaders(config.Transport),
		TLSBackend:        config.TLSBackend, QUICBackend: config.QUICBackend,
		H3Fallback: config.H3Fallback, QUICHandshakeTimeout: config.QUICHandshakeTimeout,
		TLSClientProfile: config.TLSClientProfile, HTTP2ReceiveProfile: config.HTTP2ReceiveProfile,
	})
	if err != nil {
		return nil, err
	}
	if err = plan.ApplyWithDialer(core, config.ServerName, config.SPKIPin, config.OuterDialContext, config.FallbackServers); err != nil {
		return nil, err
	}
	if err = core.SetXHTTPSettings(config.XHTTPPath, config.XHTTPHost); err != nil {
		return nil, err
	}
	if err = core.SetFallbackServers(config.FallbackServers); err != nil {
		return nil, err
	}
	if config.NodePinsFile != "" {
		if err = core.SetNodePinsFile(config.NodePinsFile); err != nil {
			return nil, err
		}
	}
	mode := config.Balance
	if mode == "" {
		mode = "failover"
	}
	if err = core.SetBalance(mode); err != nil {
		return nil, err
	}
	limit := config.MaxConnections
	if limit == 0 {
		limit = 256
	}
	core.MaxConnections = limit
	core.ConnectTimeout = config.ConnectTimeout
	core.FallbackAttemptTimeout = config.FallbackAttemptTimeout
	core.BondPipeline = config.BondPipeline
	core.Padding = config.Padding
	core.AdaptivePadding = config.AdaptivePadding
	core.ProbeKey = config.ProbeKey
	core.AdaptiveFragmentation = config.AdaptiveFragmentation
	core.TrafficShaping = config.TrafficShaping
	core.TimingJitter = config.TimingJitter
	core.EnableUDP = config.EnableUDP
	core.UDPStreaming = config.UDPStreaming
	core.UDPMultiNode = config.UDPMultiNode
	// Stop before discovery or managed backend startup. Deferred cleanup
	// releases any local transport created by preflight.
	if validateOnly {
		return nil, core.CheckManagedConfig(config.Bond)
	}
	if config.Bond {
		if config.BondDiscover {
			err = core.EnableBondDiscovery(context.Background())
		} else {
			err = core.EnableBond()
		}
		if err != nil {
			return nil, err
		}
	}
	if err := core.Prepare(context.Background()); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	success = true
	return &Client{core: core, ctx: ctx, cancel: cancel, limit: limit, conns: make(map[*ownedConn]struct{}), udpConns: make(map[*UDPConn]struct{}), listeners: make(map[net.Listener]struct{})}, nil
}

// Status returns a concurrency-safe snapshot. No addresses or secrets.
func (c *Client) Status() TransportStatus {
	return c.core.TransportStatus()
}

// NodeStatuses returns an independent snapshot of measured node traffic.
// It neither probes nodes nor changes route selection.
func (c *Client) NodeStatuses() []NodeStatus {
	return c.core.NodeStatus()
}

// NotifyNetworkChange clears cached UDP unreachability after a confirmed
// Wi-Fi/cellular route change. Omit it when the platform provides no such
// signal. With H2 fallback, new requests can try H3 after the cooldown.
func (c *Client) NotifyNetworkChange() error {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	c.core.NotifyNetworkChange()
	return nil
}

func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if c.pending+len(c.conns)+len(c.udpConns) >= c.limit {
		c.mu.Unlock()
		c.core.RecordRejection(enginestatus.SDKCapacity)
		return nil, ErrCapacity
	}
	c.pending++
	c.mu.Unlock()
	setup, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	raw, err := c.core.DialContext(setup, network, address)
	stop()
	cancel()
	c.mu.Lock()
	c.pending--
	defer c.mu.Unlock()
	if c.closed {
		if raw != nil {
			raw.Close()
		}
		return nil, net.ErrClosed
	}
	if err != nil {
		return nil, err
	}
	return c.ownLocked(raw), nil
}
func (c *Client) ownLocked(raw net.Conn) *ownedConn {
	owned := &ownedConn{Conn: raw, owner: c}
	c.conns[owned] = struct{}{}
	return owned
}

// ServeSOCKS takes ownership of listener and closes it on return or Client.Close.
// SOCKS5 supports TCP and opt-in experimental UDP ASSOCIATE. Engine necko owns its helper process.
func (c *Client) ServeSOCKS(listener net.Listener) error {
	return c.serveSOCKS(context.Background(), listener)
}

func (c *Client) serveSOCKS(ctx context.Context, listener net.Listener) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		listener.Close()
		return net.ErrClosed
	}
	c.listeners[listener] = struct{}{}
	c.mu.Unlock()
	defer func() { listener.Close(); c.mu.Lock(); delete(c.listeners, listener); c.mu.Unlock() }()
	service, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	defer func() { stop(); cancel() }()
	return c.core.ServeContext(service, &ownedListener{Listener: listener, owner: c})
}
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.cancel()
	conns := make([]*ownedConn, 0, len(c.conns))
	for conn := range c.conns {
		conns = append(conns, conn)
	}
	udpConns := make([]*UDPConn, 0, len(c.udpConns))
	for conn := range c.udpConns {
		udpConns = append(udpConns, conn)
	}
	listeners := make([]net.Listener, 0, len(c.listeners))
	for l := range c.listeners {
		listeners = append(listeners, l)
	}
	c.mu.Unlock()
	for _, l := range listeners {
		l.Close()
	}
	for _, conn := range conns {
		conn.Close()
	}
	for _, conn := range udpConns {
		conn.Close()
	}
	c.core.Close()
	return nil
}

type ownedConn struct {
	net.Conn
	owner *Client
	once  sync.Once
	err   error
}

func (c *ownedConn) Close() error {
	c.once.Do(func() { c.err = c.Conn.Close(); c.owner.mu.Lock(); delete(c.owner.conns, c); c.owner.mu.Unlock() })
	return c.err
}

// SetLinger preserves TCP reset signalling through the supervised SOCKS adapter.
func (c *ownedConn) SetLinger(seconds int) error {
	if tcp, ok := c.Conn.(interface{ SetLinger(int) error }); ok {
		return tcp.SetLinger(seconds)
	}
	return errors.ErrUnsupported
}
func (c *ownedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

type ownedListener struct {
	net.Listener
	owner *Client
}

func (l *ownedListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.owner.mu.Lock()
		if l.owner.closed {
			l.owner.mu.Unlock()
			raw.Close()
			return nil, net.ErrClosed
		}
		if l.owner.pending+len(l.owner.conns)+len(l.owner.udpConns) >= l.owner.limit {
			l.owner.mu.Unlock()
			l.owner.core.RecordRejection(enginestatus.SDKCapacity)
			raw.Close()
			continue
		}
		conn := l.owner.ownLocked(raw)
		l.owner.mu.Unlock()
		return conn, nil
	}
}

// AccessUser configures an opaque stable account ID and a high-entropy Basic credential.
type AccessUser = access.User
type AccessPolicy = access.Document
type AccessSnapshot = access.Snapshot
type AccessController = access.Controller

// NewAccessController uses a Linux durable ledger when stateFile is nonempty.
// The caller owns Close. An empty stateFile explicitly selects volatile accounting.
func NewAccessController(policy AccessPolicy, stateFile string) (*AccessController, error) {
	return access.New(policy, stateFile)
}

type ServerConfig struct {
	EgressProxy string // socks5://[user:password@]numeric-IP:port; empty keeps direct mode.
	EgressDNS   string // Numeric DNS IP:port via SOCKS TCP; defaults to 1.1.1.1:53.
	// RequireProtocolNegotiation rejects authenticated builtin TCP/UDP requests.
	RequireProtocolNegotiation bool

	Access                   *AccessController // Alternative to Credentials; shared by all server transports.
	Credentials              Credentials
	XHTTPPath, XHTTPHost     string
	AllowPrivateDestinations bool // False rejects private/loopback/link-local targets.
	BondHub                  bool // Serve authenticated Bond sessions with one common exit. Call Server.Close when done.
	EnableUDP                bool // Experimental authenticated HTTPS datagram relay; off by default.
	MaxTunnels               int  // 0 uses 256.
	DialTimeout              time.Duration
	Padding                  bool
	AdaptivePadding          bool          // Accept opt-in adaptive-v1 mode alongside initial-v1.
	ProbeKey                 string        // Fresh per-request HMAC proof secret; strict policy only.
	AdaptiveFragmentation    bool          // Opt-in inner adaptive-v1 record size variation.
	TrafficShaping           bool          // Bound downlink zero-fill padding to one-eighth.
	TimingJitter             time.Duration // Max 5ms; only on small adaptive downlink records.
	Cover                    http.Handler  // Public site for ordinary/rejected requests; nil returns 404.
}

// Server is an http.Handler for verified TLS 1.3. Use ServeHTTPSContext for
// an SDK-owned Mozilla NSS TCP listener, or ServeHTTP with a host-owned listener.
type Server struct {
	core   *tunnel.Server
	replay *reality.ReplayCache
}

func NewServer(config ServerConfig) (*Server, error) {
	if err := stealth.ValidateTimingJitter(config.TimingJitter, config.AdaptivePadding); err != nil {
		return nil, err
	}
	if err := stealth.ValidateFragmentation(config.AdaptiveFragmentation, config.AdaptivePadding); err != nil {
		return nil, err
	}
	if err := stealth.ValidateTrafficShaping(config.TrafficShaping, config.AdaptivePadding); err != nil {
		return nil, err
	}
	if err := stealth.ValidateProbeKey(config.ProbeKey, config.RequireProtocolNegotiation); err != nil {
		return nil, err
	}
	if (config.Access == nil && !authheader.ValidCredentials(config.Credentials.Username, config.Credentials.Password)) || (config.Access != nil && (config.Credentials.Username != "" || config.Credentials.Password != "")) {
		return nil, errors.New("server credentials required")
	}
	if config.MaxTunnels < 0 || config.DialTimeout < 0 {
		return nil, errors.New("negative server limit or timeout")
	}
	settings, err := xhttp.Normalize(config.XHTTPPath, config.XHTTPHost)
	if err != nil {
		return nil, err
	}
	exit, err := egress.New(config.EgressProxy, config.EgressDNS)
	if err != nil {
		return nil, err
	}
	if config.BondHub && config.RequireProtocolNegotiation {
		return nil, errors.New("strict protocol policy is not supported with Bond")
	}
	core := &tunnel.Server{Egress: exit, RequireProtocolNegotiation: config.RequireProtocolNegotiation, Access: config.Access, Username: config.Credentials.Username, Password: config.Credentials.Password, XHTTPSettings: settings, AllowPrivate: config.AllowPrivateDestinations, EnableUDP: config.EnableUDP, MaxTunnels: config.MaxTunnels, DialTimeout: config.DialTimeout, Padding: config.Padding, AdaptivePadding: config.AdaptivePadding, ProbeKey: config.ProbeKey, AdaptiveFragmentation: config.AdaptiveFragmentation, TrafficShaping: config.TrafficShaping, TimingJitter: config.TimingJitter, Cover: config.Cover}
	if config.BondHub {
		core.Bond = core.NewBondHub()
	}
	return &Server{core: core, replay: new(reality.ReplayCache)}, nil
}

// Close terminates active Bond sessions. Listener lifetime remains owned by
// the caller of ServeHTTPSContext or ServeHTTP3Context.
func (s *Server) Close() error {
	if hub, ok := s.core.Bond.(interface{ Close() error }); ok {
		return hub.Close()
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS13 {
		http.NotFound(w, r)
		return
	}
	s.core.ServeHTTP(w, r)
}
