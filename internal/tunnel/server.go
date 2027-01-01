package tunnel

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/access"
	"github.com/SawaMEN/VetroffProxy/internal/authheader"
	"github.com/SawaMEN/VetroffProxy/internal/bond"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/cluster"
	"github.com/SawaMEN/VetroffProxy/internal/egress"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/stealth"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
	"golang.org/x/net/http2"
	"golang.org/x/net/netutil"
)

// Server terminates authenticated native H2 CONNECT, H2/H3 POST and WSS.
// It has no Firefox fingerprint parity. Padding is an opt-in experiment.
type Server struct {
	QUICCongestion string // Local HTTP/3 sender profile.
	// RequireProtocolNegotiation rejects authenticated builtin TCP/UDP requests.
	// Outer WSS/XHTTP handshakes and cluster/bond extensions are separate.
	RequireProtocolNegotiation bool
	// ProbeKey requires a fresh HMAC proof on every authenticated TCP/UDP
	// transport request. Empty keeps the existing cover/auth behavior.
	ProbeKey         string
	probeMu          sync.Mutex
	probeUsed        map[string]int64
	probeUsedByOwner map[string]map[string]int64

	// Access is mutually exclusive with builtin credentials; set before serving.
	Access *access.Controller

	XHTTPSettings xhttp.Settings // Configure before serving; common cluster route.
	Username      string
	Password      string
	AllowPrivate  bool
	// EnableUDP admits bounded authenticated one-shot datagram relay requests.
	EnableUDP   bool
	Egress      *egress.Proxy // Optional fail-closed TCP/UDP and DNS cascade; set before serving.
	Resolver    *net.Resolver
	DialTimeout time.Duration
	// Padding enables support for explicitly negotiated initial-v1 records.
	Padding bool
	// AdaptivePadding enables the optional adaptive-v1 framed CONNECT mode.
	AdaptivePadding bool
	// AdaptiveFragmentation varies inner adaptive-v1 downlink record sizes.
	AdaptiveFragmentation bool
	// TrafficShaping caps cumulative zero-fill padding on downlink frames.
	TrafficShaping bool
	// TimingJitter limits optional delays on small adaptive downlink records.
	TimingJitter time.Duration
	// MaxTunnels bounds authenticated dialing/relay work across this Server.
	// Zero uses 256. Configure before serving and do not copy Server after use.
	MaxTunnels int
	// MaxCoverRequests limits concurrent public/unauthorized HTTP handlers,
	// independently of authenticated tunnels. Zero uses 64. Configure before
	// serving and do not copy Server after first use.
	MaxCoverRequests    int
	activeTunnels       atomic.Int64
	activeBondRequests  atomic.Int64
	activeCoverRequests atomic.Int64
	activeWebSockets    atomic.Int64
	xhttpSettingsOnce   sync.Once
	xhttpNormalized     xhttp.Settings
	xhttpValid          bool
	xhttpOnce           sync.Once
	xhttpServer         *xhttp.Server
	// Cover serves ordinary requests and rejected probes. Nil returns a plain 404.
	Cover http.Handler
	// Bond is an opt-in hub or relay, behind the same authentication boundary.
	Bond http.Handler
	// BondRelayOnly prevents managed relays from becoming unmetered direct exits.
	BondRelayOnly bool
	// Cluster is authenticated coordinator discovery on the common exit.
	Cluster http.Handler
}

func (s *Server) matchesXHTTP(r *http.Request) bool {
	s.xhttpSettingsOnce.Do(func() {
		normalized, err := xhttp.Normalize(s.XHTTPSettings.Path, s.XHTTPSettings.Host)
		if err == nil {
			s.xhttpNormalized = normalized
			s.xhttpValid = true
		}
	})
	if !s.xhttpValid {
		return false
	}
	if !strings.HasPrefix(r.URL.Path, s.xhttpNormalized.Path) {
		return false
	}
	return xhttp.MatchesAt(r, s.xhttpNormalized)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		s.cover(w, r)
		return
	}
	if protocolRequest(r) {
		if s.ProbeKey != "" && !s.acceptProbe(w, r) {
			s.cover(w, r)
			return
		}
		if !s.acceptProtocol(w, r) {
			return
		}
	}
	inner := isInnerCarrier(r.Context())
	if !inner && r.ProtoMajor == 2 && s.matchesXHTTP(r) {
		s.serveXHTTP(w, r)
		return
	}
	if !inner && r.Method == http.MethodGet && r.ProtoMajor == 1 && r.TLS != nil && r.URL.Path == wsPath {
		s.serveWSS(w, r)
		return
	}
	if r.Method == http.MethodPost && (r.ProtoMajor == 2 || r.ProtoMajor == 3) && r.URL.Path == postPath {
		r = r.Clone(r.Context())
		r.Method = http.MethodConnect
		r.Host = r.Header.Get(targetHeader)
		r.Header.Del(targetHeader)
	}

	if s.Cluster != nil && r.Method == http.MethodGet && (r.ProtoMajor == 2 || r.ProtoMajor == 3) && r.URL.Path == cluster.Path {
		if !s.acquireTunnel() {
			http.Error(w, "server busy", http.StatusServiceUnavailable)
			return
		}
		defer s.activeTunnels.Add(-1)
		s.Cluster.ServeHTTP(w, r)
		return
	}
	if s.Bond != nil && r.Method == http.MethodPost && (r.ProtoMajor == 2 || r.ProtoMajor == 3) && r.URL.Path == bond.Path {
		if !s.acquireBond() {
			http.Error(w, "server busy", http.StatusServiceUnavailable)
			return
		}
		defer s.activeBondRequests.Add(-1)
		s.Bond.ServeHTTP(w, r)
		return
	}
	if s.BondRelayOnly {
		s.cover(w, r)
		return
	}
	if s.EnableUDP && r.Method == http.MethodPost && r.URL.Path == udpPath &&
		(r.ProtoMajor == 2 || r.ProtoMajor == 3) {
		s.serveUDP(w, r)
		return
	}
	if s.EnableUDP && r.Method == http.MethodPost && r.URL.Path == udpStreamPath &&
		(r.ProtoMajor == 2 || r.ProtoMajor == 3) {
		s.serveUDPStream(w, r)
		return
	}
	if r.Method != http.MethodConnect || (r.ProtoMajor != 2 && r.ProtoMajor != 3) {
		s.cover(w, r)
		return
	}
	paddingMode, err := paddingModeRequested(r.Header)
	if err != nil || !s.acceptsPadding(paddingMode) {
		http.Error(w, "unsupported padding mode", http.StatusBadRequest)
		return
	}
	host, port, err := splitTarget(r.Host)
	if err != nil {
		http.Error(w, "invalid CONNECT authority", http.StatusBadRequest)
		return
	}
	if !s.acquireTunnel() {
		http.Error(w, "server busy", http.StatusServiceUnavailable)
		return
	}
	defer s.activeTunnels.Add(-1)
	ctx, cancel := context.WithTimeout(r.Context(), s.timeout())
	upstream, err := s.dialTarget(ctx, host, port)
	cancel()
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, access.ErrLimited) || errors.Is(err, access.ErrQuota) {
			status = http.StatusTooManyRequests
		}
		http.Error(w, "destination unavailable", status)
		return
	}
	defer upstream.Close()
	// A disconnected H2 stream must release a silent destination socket too.
	stopClose := context.AfterFunc(r.Context(), func() { _ = upstream.Close() })
	defer stopClose()

	// HTTP/2 and HTTP/3 allow reading the request while streaming a response.
	if paddingMode != "" {
		w.Header().Set(paddingHeader, paddingMode)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	f, ok := w.(http.Flusher)
	if !ok {
		return
	}
	f.Flush()

	incoming, outgoing := paddedStreams(r.Context(), paddingMode, r.Body, flushingWriter{w: w, flusher: f}, s.TimingJitter, s.AdaptiveFragmentation, s.TrafficShaping)
	incomingDone := make(chan struct{})
	go func() {
		defer close(incomingDone)
		_, err := fastCopy(upstream, incoming)
		if err != nil {
			_ = upstream.Close()
			return
		}
		if tcp, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tcp.CloseWrite()
		}
	}()

	// Flush small chunks immediately; otherwise an interactive tunnel can stall.
	_, downloadErr := fastCopyHTTPResponse(outgoing, upstream)
	_ = upstream.Close()
	_ = r.Body.Close()
	<-incomingDone
	if downloadErr != nil {
		// Headers may already be committed. Returning normally would emit a
		// successful END_STREAM and disguise a truncated TCP response as EOF.
		// net/http converts ErrAbortHandler to a stream reset without a log
		// stack, after the destination and upload worker have been released.
		panic(http.ErrAbortHandler)
	}
}

// acceptProbe consumes an authenticated proof exactly once. The fixed-size
// cache refuses new proofs when full rather than evicting live replay entries.
// In multi-user managed access mode, caches are partitioned per owner so one
// user cannot exhaust the replay cache for other accounts.
func (s *Server) acceptProbe(w http.ResponseWriter, r *http.Request) bool {
	var proof string
	var stamp int64
	if pre, ok := r.Context().Value(verifiedProbeKey{}).(verifiedProbe); ok {
		proof, stamp = pre.proof, pre.stamp
	} else {
		var present, valid bool
		proof, present, valid = protocolValue(r.Header, stealth.ProbeHeader)
		if !valid || !present {
			return false
		}
		var ok bool
		stamp, ok = stealth.VerifyProbeProof(s.ProbeKey, proof, time.Now())
		if !ok {
			return false
		}
	}
	confirmation, err := stealth.ProbeConfirmation(s.ProbeKey, proof)
	if err != nil {
		return false
	}
	expiry := stamp + int64(stealth.ProbeWindow/time.Second)
	owner := access.Owner(r.Context())
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	if owner == "" {
		if s.probeUsed == nil {
			s.probeUsed = make(map[string]int64)
		}
		if _, exists := s.probeUsed[proof]; exists {
			return false
		}
		if len(s.probeUsed) >= stealth.MaxProbeCache {
			now := time.Now().Unix()
			for token, exp := range s.probeUsed {
				if exp < now {
					delete(s.probeUsed, token)
				}
			}
			if len(s.probeUsed) >= stealth.MaxProbeCache {
				return false
			}
		}
		s.probeUsed[proof] = expiry
	} else {
		const perOwnerCap = 1024
		const maxOwners = 1024
		if s.probeUsedByOwner == nil {
			s.probeUsedByOwner = make(map[string]map[string]int64)
		}
		cache := s.probeUsedByOwner[owner]
		if cache == nil {
			if len(s.probeUsedByOwner) >= maxOwners {
				now := time.Now().Unix()
				for k, m := range s.probeUsedByOwner {
					for token, exp := range m {
						if exp < now {
							delete(m, token)
						}
					}
					if len(m) == 0 {
						delete(s.probeUsedByOwner, k)
					}
				}
				if len(s.probeUsedByOwner) >= maxOwners {
					return false
				}
			}
			cache = make(map[string]int64)
			s.probeUsedByOwner[owner] = cache
		}
		if _, exists := cache[proof]; exists {
			return false
		}
		if len(cache) >= perOwnerCap {
			now := time.Now().Unix()
			for token, exp := range cache {
				if exp < now {
					delete(cache, token)
				}
			}
			if len(cache) >= perOwnerCap {
				return false
			}
		}
		cache[proof] = expiry
	}
	w.Header().Set(stealth.ProbeAcceptedHeader, confirmation)
	return true
}

func (s *Server) authorized(r *http.Request) bool {
	if s.Access != nil {
		return access.Authenticated(r.Context())
	}

	user, pass, ok := authheader.Parse(r.Header)
	if !ok || s.Username == "" || s.Password == "" {
		return false
	}
	// Fixed-size digests avoid prefix/length information from direct comparison.
	u1, u2 := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(s.Username))
	p1, p2 := sha256.Sum256([]byte(pass)), sha256.Sum256([]byte(s.Password))
	return subtle.ConstantTimeCompare(u1[:], u2[:])&subtle.ConstantTimeCompare(p1[:], p2[:]) == 1
}

func (s *Server) timeout() time.Duration {
	if s.DialTimeout > 0 {
		return s.DialTimeout
	}
	return 10 * time.Second
}

func splitTarget(address string) (string, string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return "", "", errors.New(i18n.Text("missing host or port"))
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", "", errors.New(i18n.Text("invalid port"))
	}
	return host, port, nil
}

func (s *Server) dialTarget(ctx context.Context, host, port string) (net.Conn, error) {
	return access.Dial(ctx, func(ctx context.Context) (net.Conn, error) { return s.dialRawTarget(ctx, host, port) })
}
func (s *Server) dialRawTarget(ctx context.Context, host, port string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: s.timeout(), KeepAlive: 30 * time.Second}
	dial := dialer.DialContext
	if s.Egress != nil {
		dial = s.Egress.DialContext
	}
	return s.dialResolvedTarget(ctx, host, port, dial)
}

// dialResolvedTarget owns resolution and passes only filtered numeric addresses
// to the socket dialer. Keep DNS and dialing in this single policy boundary.
func (s *Server) dialResolvedTarget(ctx context.Context, host, port string, dial contextDial) (net.Conn, error) {
	resolver := s.destinationResolver()
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else {
		var err error
		ips, err = resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	// Filter and pin all addresses before racing IPv4/IPv6; never re-resolve a
	// hostname in the dialer (which would permit DNS rebinding past the filter).
	permitted := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if s.AllowPrivate || safePublicIP(ip) {
			permitted = append(permitted, ip)
		}
	}
	if len(permitted) == 0 {
		return nil, errors.New(i18n.Text("no permitted destination addresses"))
	}
	return dialFamilies(ctx, permitted, port, 250*time.Millisecond, dial)
}

type flushingWriter struct {
	w       http.ResponseWriter
	flusher http.Flusher
}

func (fw flushingWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	fw.flusher.Flush()
	return n, err
}

// acquireCover bounds potentially slow local file reads and custom cover
// handlers without consuming the admission slots reserved for tunnels.
func (s *Server) acquireCover() bool {
	limit := s.MaxCoverRequests
	if limit <= 0 {
		limit = 64
	}
	for {
		active := s.activeCoverRequests.Load()
		if active >= int64(limit) {
			return false
		}
		if s.activeCoverRequests.CompareAndSwap(active, active+1) {
			return true
		}
	}
}

func (s *Server) acquireTunnel() bool {
	limit := s.MaxTunnels
	if limit <= 0 {
		limit = 256
	}
	for {
		active := s.activeTunnels.Load()
		if active >= int64(limit) {
			return false
		}
		if s.activeTunnels.CompareAndSwap(active, active+1) {
			return true
		}
	}
}

// acquireBond bounds concurrent Bond HTTP/lane streams independently from
// direct tunnel slots so persistent lanes (up to 16 per session) cannot starve
// CONNECT, UDP, Cluster discovery, or opClose teardown requests.
func (s *Server) acquireBond() bool {
	limit := s.MaxTunnels
	if limit <= 0 {
		limit = 256
	}
	bondLimit := int64(limit) * 16
	for {
		active := s.activeBondRequests.Load()
		if active >= bondLimit {
			return false
		}
		if s.activeBondRequests.CompareAndSwap(active, active+1) {
			return true
		}
	}
}

// A configured cascade owns DNS too; never use the host resolver in that mode.
func (s *Server) destinationResolver() *net.Resolver {
	if s.Egress != nil {
		return s.Egress.Resolver()
	}
	return s.Resolver
}
func (s *Server) dialUDPTarget(ctx context.Context, dest string) (net.Conn, error) {
	return access.Dial(ctx, func(ctx context.Context) (net.Conn, error) {
		if s.Egress != nil {
			return s.Egress.DialContext(ctx, "udp", dest)
		}
		return (&net.Dialer{Timeout: s.timeout()}).DialContext(ctx, "udp", dest)
	})
}

// ErrMozillaTCPShutdown indicates that native connections outlived their drain deadline.
var ErrMozillaTCPShutdown = errors.New("NSS TCP connection shutdown timed out")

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

// PrepareMozillaTCP configures the one shared HTTP/2 server before starting
// goroutines. NSS alone performs TCP TLS handshakes; authenticated ALPN
// dispatches to H2 ServeConn or the H1 server on an already secure connection.
// Pass a nil REALITY identity for PKI. The returned function owns the listener.
// Invoke it exactly once.
// A preparation error leaves ownership of listener with the caller.
func PrepareMozillaTCP(parent context.Context, server *http.Server, listener net.Listener, config *tls.Config, limit int, cfg *reality.Server) (func() error, error) {
	if !buildinfo.NSSAvailable {
		return nil, errors.New("Mozilla NSS server backend is unavailable")
	}
	if server == nil || listener == nil || config == nil || limit < 1 {
		return nil, errors.New("invalid Mozilla TCP server arguments")
	}
	if config.MinVersion != tls.VersionTLS13 || config.MaxVersion != tls.VersionTLS13 ||
		(config.GetCertificate == nil) != (cfg != nil) || config.GetConfigForClient != nil || config.ClientAuth != tls.NoClientCert {
		return nil, errors.New("unsupported NSS server TLS configuration")
	}
	if cfg != nil {
		if !nsstls.RealityAvailable() {
			return nil, reality.ErrUnavailable
		}
		if cfg.Name() == "" || len(config.Certificates) != 0 || len(config.NextProtos) != 1 || config.NextProtos[0] != "h2" {
			return nil, reality.ErrConfig
		}
	}
	accept := func(ctx context.Context, raw net.Conn) (net.Conn, error) {
		if cfg != nil {
			return nsstls.AcceptRealityContext(ctx, raw, cfg)
		}
		certificate, err := config.GetCertificate(nil)
		if err != nil {
			return nil, err
		}
		return nsstls.AcceptTLSContext(ctx, raw, certificate, config.NextProtos)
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
				secure, err := accept(ctx, tracked)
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
				return ErrMozillaTCPShutdown
			}
		}
		return acceptErr
	}, nil
}
