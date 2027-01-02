package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/access"
	"github.com/SawaMEN/VetroffProxy/internal/bond"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
)

// BondMetrics returns a local snapshot of the current Bond ingress paths.
// It does not emit network probes and contains no destination addresses.
// Discovery may replace the path snapshot when its manifest changes.
func (c *Client) BondMetrics() []bond.BondPathMetric {
	if c.bondDiscovery != nil {
		c.bondDiscovery.mu.Lock()
		carrier := c.bondDiscovery.current
		c.bondDiscovery.mu.Unlock()
		if carrier != nil {
			return carrier.PathMetrics()
		}
		return nil
	}
	if c.bondClient != nil {
		return c.bondClient.PathMetrics()
	}
	return nil
}

// ConfigureVAT selects a single logical Bond session across native H3 and H2.
// Configure the authenticated transports first, then enable Bond as usual.
func (c *Client) ConfigureVAT() error {
	if c.managed != nil || c.nativeTransport != "h3-connect" || !c.quic.fallback || c.bondClient != nil || c.bondDiscovery != nil {
		return errors.New("VAT requires native HTTP/3 with HTTP/2 recovery")
	}
	c.vat = true
	return nil
}

func (c *Client) configureBondScheduling() error {
	if c.vat {
		if (c.UDPStreaming && !c.EnableUDP) || c.UDPMultiNode || c.BondLanes || c.Padding || c.AdaptivePadding {
			return errors.New("VAT requires Bond records without independent UDP routes, padding or persistent lanes")
		}
		c.BondAdaptive, c.BondAutoTune = true, true
		if c.BondTraffic == "" || c.BondTraffic == "builtin" {
			c.BondTraffic = "auto"
		}
	}
	return validateBondTraffic(c.BondTraffic, c.BondAdaptive)
}

func validateBondTraffic(mode string, adaptive bool) error {
	switch mode {
	case "", "builtin":
		return nil
	case "auto", "latency", "throughput":
		if adaptive {
			return nil
		}
		return errors.New("bond traffic mode requires --bond-adaptive")
	default:
		return errors.New("invalid bond traffic mode")
	}
}

func (c *Client) EnableBond() error {
	if c.RequireProtocolNegotiation {
		return errors.New("strict protocol policy is not supported with bond/discovery")
	}
	if c.managed != nil && !c.fullManagedHTTP() {
		return errors.New("Necko does not support bond or discovery")
	}
	if err := c.configureBondScheduling(); err != nil {
		return err
	}
	if c.BondRoute != "" && c.BondRoute != "builtin" {
		return errors.New("smart bond route requires authenticated discovery")
	}
	if c.balance == "adaptive" {
		return errors.New("adaptive balance cannot be combined with bond")
	}
	if c.bondDiscovery != nil {
		return i18n.Error("invalid cluster configuration")
	}
	if c.BondPipeline != 0 && c.BondPipeline != 4 && c.BondPipeline != 8 {
		return errors.New(i18n.Text("bond pipeline must be auto, 4 or 8"))
	}
	if len(c.fallbackServers) == 0 && !c.vat {
		return errors.New(i18n.Text("bond requires at least two trusted nodes"))
	}
	if c.FallbackAttemptTimeout > 0 && c.FallbackAttemptTimeout < 100*time.Millisecond {
		return errors.New(i18n.Text("bond attempt timeout must be at least 100ms"))
	}
	c.bondClient = &bond.Client{VAT: c.vat, OnVATUploadACK: c.status.VATUploadACK, OnVATRecovered: c.status.VATRecovered, RetryableH3: retryableBondH3, Endpoints: append([]*url.URL{c.ServerURL}, c.fallbackServers...), Transport: c.transport, Username: c.Username, Password: c.Password, AttemptTimeout: c.FallbackAttemptTimeout, SetupTimeout: c.ConnectTimeout, Pipeline: c.BondPipeline, PersistentLanes: c.BondLanes, Adaptive: c.BondAdaptive, AutoTune: c.BondAutoTune, TrafficMode: c.BondTraffic}
	return nil
}
func (c *Client) handleBondContext(ctx context.Context, conn net.Conn, target string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	carrier := c.bondClient
	if c.bondDiscovery != nil {
		var err error
		carrier, err = c.discoveredBond(ctx)
		if err != nil {
			_ = socks5Reply(conn, 0x05)
			return
		}
	}
	stream, err := carrier.OpenMode(ctx, target, c.bondMode())
	if err != nil {
		_ = socks5Reply(conn, 0x05)
		return
	}
	defer stream.Close()
	if err := socks5Reply(conn, 0); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})
	download, upload := c.paddedStreams(ctx, stream, stream)
	uploadDone := make(chan struct{})
	go func() {
		defer close(uploadDone)
		_, err := fastCopy(upload, conn)
		if err == nil {
			err = stream.CloseWrite()
		}
		if err != nil {
			cancel()
		}
	}()
	_, downloadErr := fastCopy(conn, download)
	if downloadErr != nil {
		if tcp, ok := conn.(interface{ SetLinger(int) error }); ok {
			_ = tcp.SetLinger(0)
		}
	}
	cancel()
	_ = conn.Close()
	_ = stream.Close()
	<-uploadDone
}

// NewBondHub uses the same resolved-IP policy as ordinary CONNECT.
func (s *Server) NewBondHub() *bond.Hub {
	hub := &bond.Hub{MaxSessions: s.MaxTunnels, Owner: access.Owner, SessionContext: access.Scope, Dial: func(ctx context.Context, target string) (net.Conn, error) {
		host, port, err := splitTarget(target)
		if err != nil {
			return nil, err
		}
		return s.dialTarget(ctx, host, port)
	}}
	hub.DialExtended = func(dial, lifetime context.Context, target string, mode bond.Mode) (net.Conn, error) {
		if mode == bond.UDPStream {
			return s.bondUDP(lifetime)
		}
		padding := map[bond.Mode]string{bond.Initial: paddingVersion, bond.Adaptive: adaptivePaddingVersion, bond.InitialAdaptive: combinedPaddingVersion}[mode]
		if padding == "" || !s.acceptsPadding(padding) {
			return nil, errors.New("bond padding not enabled")
		}
		conn, err := hub.Dial(dial, target)
		if err != nil {
			return nil, err
		}
		return s.paddedBondConn(lifetime, conn, padding), nil
	}
	return hub
}

// NewBondRelayIdentity forwards only to one explicit trusted hub over verified TLS/h2.
// Configure the same proxy credentials on the relay and hub. No redirects.
func NewBondRelayIdentity(raw, user, password, ca, sni, pin string) (http.Handler, func(), error) {
	upstream, err := NewClient(raw, user, password, ca)
	if err != nil {
		return nil, nil, err
	}
	if err := upstream.SetServerIdentity(sni, pin); err != nil {
		upstream.Close()
		return nil, nil, err
	}
	return newBondRelay(upstream)
}

// NewBondRelayReality authenticates the hub independently of the relay's
// incoming listener. No CA fallback or change of upstream is allowed.
func NewBondRelayReality(raw, user, password, clientFile string) (http.Handler, func(), error) {
	identity, err := reality.LoadClient(clientFile)
	if err != nil {
		return nil, nil, err
	}
	upstream, err := NewClient(raw, user, password, "")
	if err != nil {
		return nil, nil, err
	}
	if err := upstream.ConfigureReality(identity, "h2-connect", MozillaProfiles{}, false, 0); err != nil {
		upstream.Close()
		return nil, nil, err
	}
	return newBondRelay(upstream)
}

func newBondRelay(upstream *Client) (http.Handler, func(), error) {
	endpoint := *upstream.ServerURL
	endpoint.Path = bond.Path
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		streaming := r.Header.Get(bond.LaneHeader) == bond.LaneVersion
		if !streaming && r.ContentLength > 64<<10 {
			http.Error(w, "bad frame", http.StatusBadRequest)
			return
		}
		u := endpoint
		req := r.Clone(r.Context())
		req.URL = &u
		req.Host = u.Host
		req.RequestURI = ""
		if !streaming {
			req.Body = io.NopCloser(io.LimitReader(r.Body, 64<<10))
		}
		resp, err := upstream.transport.RoundTrip(req)
		if err != nil {
			status := http.StatusGatewayTimeout
			if terminalSetupError(err) {
				status = http.StatusBadGateway
			}
			http.Error(w, "hub unavailable", status)
			return
		}
		defer resp.Body.Close()
		laneResp := streaming && resp.StatusCode == http.StatusOK && resp.Header.Get(bond.LaneHeader) == bond.LaneVersion
		if resp.Header.Get(bond.LaneHeader) == bond.LaneVersion {
			w.Header().Set(bond.LaneHeader, bond.LaneVersion)
		}
		w.WriteHeader(resp.StatusCode)
		if resp.ContentLength == 0 {
			return
		}
		if laneResp {
			controller := http.NewResponseController(w)
			if err := controller.Flush(); err != nil {
				return
			}
			if _, err := copyBondLaneResponse(w, controller, resp.Body); err != nil && r.Context().Err() == nil {
				panic(http.ErrAbortHandler)
			}
		} else {
			n, err := copyBondResponse(w, io.LimitReader(resp.Body, (64<<10)+1))
			if (err != nil || n > 64<<10) && r.Context().Err() == nil {
				panic(http.ErrAbortHandler)
			}
		}
	})
	return handler, upstream.Close, nil
}

// One global bounded cache avoids allocating a copy buffer for every relay RPC.
// Buffers are exclusively owned during CopyBuffer and cleared before reuse.
var relayCopyBuffers = make(chan *[32 << 10]byte, 32)
var relayLaneBuffers = make(chan *[(32 << 10) + 6]byte, 32)

func copyBondResponse(w io.Writer, r io.Reader) (int64, error) {
	var buffer *[32 << 10]byte
	select {
	case buffer = <-relayCopyBuffers:
	default:
		buffer = new([32 << 10]byte)
	}
	defer func() {
		clear(buffer[:])
		select {
		case relayCopyBuffers <- buffer:
		default:
		}
	}()
	return io.CopyBuffer(w, r, buffer[:])
}

// Forward one bounded reply at a time. Flushing arbitrary transport Read chunks
// would turn a split six-byte header into its own TLS/H2 write.
func copyBondLaneResponse(w http.ResponseWriter, controller *http.ResponseController, r io.Reader) (int64, error) {
	var buffer *[(32 << 10) + 6]byte
	select {
	case buffer = <-relayLaneBuffers:
	default:
		buffer = new([(32 << 10) + 6]byte)
	}
	defer func() {
		clear(buffer[:])
		select {
		case relayLaneBuffers <- buffer:
		default:
		}
	}()
	var total int64
	for {
		if _, err := io.ReadFull(r, buffer[:6]); err != nil {
			if err == io.EOF {
				return total, nil
			}
			return total, err
		}
		size := binary.BigEndian.Uint32(buffer[2:6])
		if size > 32<<10 {
			return total, errors.New("oversized bond lane reply")
		}
		n := int(size)
		if _, err := io.ReadFull(r, buffer[6:6+n]); err != nil {
			return total, err
		}
		written, err := w.Write(buffer[:6+n])
		total += int64(written)
		if err != nil {
			return total, err
		}
		if written != 6+n {
			return total, io.ErrShortWrite
		}
		if err := controller.Flush(); err != nil {
			return total, err
		}
	}
}
