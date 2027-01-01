package tunnel

import (
	"crypto/tls"
	"net/http"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
)

// Every configured ingress must authenticate as the same REALITY identity.
// The transport retains its per-origin HTTP pools and never tries PKI.
func (c *Client) ConfigureReality(cfg *reality.Client, mode string, profiles MozillaProfiles, fallback bool, timeout time.Duration) error {
	if cfg == nil || c.reality != nil || c.managed != nil || c.CACertFile != "" || c.bondClient != nil || c.bondDiscovery != nil || validateQUICHandshakeTimeout(timeout) != nil {
		return reality.ErrConfig
	}
	if p, ok := c.transport.(*identityPool); ok && len(p.nodePolicies) > 0 {
		return reality.ErrConfig
	}
	oldMode, oldProfile, oldQUIC := c.nativeTransport, c.h2ReceiveProfile, c.quic
	oldTLS := c.tlsClientProfile
	quicBackend := "none"
	if isH3Transport(mode) {
		if fallback && timeout == 0 {
			timeout = 2 * time.Second
		}
		quicBackend = "neqo"
		c.quic = quicSettings{backend: quicBackend, fallback: fallback, timeout: timeout, status: c.status, profile: profiles.QUIC}
	} else if profiles.QUIC != "" || timeout != 0 || fallback {
		return reality.ErrConfig
	}
	c.reality, c.nativeTransport, c.h2ReceiveProfile = cfg, mode, profiles.HTTP2
	c.tlsClientProfile = profiles.TLS
	if err := c.SetTLSBackend("nss"); err != nil {
		c.reality, c.nativeTransport, c.h2ReceiveProfile, c.quic = nil, oldMode, oldProfile, oldQUIC
		c.tlsClientProfile = oldTLS
		return err
	}
	fallbackStatus := "none"
	if fallback {
		fallbackStatus = "h2"
	}
	c.SetEngineStatus("mozilla", mode, "nss", quicBackend, fallbackStatus)
	return nil
}

func (c *Client) installReality(backend string) error {
	mode := c.nativeTransport
	if backend != "nss" || c.identity != (tlsidentity.Policy{}) || c.bondClient != nil || c.bondDiscovery != nil {
		return reality.ErrConfig
	}
	var outer tlsTransport
	var err error
	tcpDial := congestion.TCPDial(c.outerDial, c.quic.tcpCC)
	route := "h2"
	if isH3Transport(mode) {
		if c.quic.backend != "neqo" || c.h2ReceiveProfile != "" || c.tlsClientProfile != "" {
			return reality.ErrConfig
		}
		route = "h3"
		h3, err := neqo.NewRealityTransport(c.reality, c.quic.timeout, c.quic.profile, c.quic.quicCC, c.outerDial)
		if err != nil {
			return err
		}
		outer = h3
		if c.quic.fallback {
			h2, err := nsstls.NewRealityTransport(c.reality, c.quic.profile, c.quic.profile, tcpDial)
			if err != nil {
				h3.CloseIdleConnections()
				return err
			}
			outer = &neqoFallbackTransport{h3: h3, h2: h2, h3Selector: h3Selector{status: c.status}}
		}
	} else {
		if c.quic.backend != "" || c.quic.timeout != 0 || (mode != "h2-connect" && mode != "h2-post" && !xhttp.IsMode(mode)) {
			return reality.ErrConfig
		}
		outer, err = nsstls.NewRealityTransport(c.reality, c.h2ReceiveProfile, c.tlsClientProfile, tcpDial)
	}
	if err != nil {
		return err
	}
	transport := outer
	if !c.quic.fallback {
		transport = observedTransport{tlsTransport: outer, status: c.status, route: route}
	}
	if mode == "h2-post" || mode == "h3-post" {
		transport = postTransport{tlsTransport: transport, host: c.reality.Name()}
	} else if xhttp.IsMode(mode) {
		transport = newXHTTPWithOuter(mode, &tls.Config{ServerName: c.reality.Name()}, basicAuth(c.Username, c.Password), c.xhttpSettings, transport)
	}
	c.transport.CloseIdleConnections()
	c.backend = backend
	c.transport = realityOrigin{transport, c}
	return nil
}

type realityOrigin struct {
	tlsTransport
	client *Client
}

func (t realityOrigin) NetworkChanged() {
	if n, ok := t.tlsTransport.(interface{ NetworkChanged() }); ok {
		n.NetworkChanged()
	} else {
		t.CloseIdleConnections()
	}
}

func (t realityOrigin) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.client.trustedOrigin(req) {
		if req != nil && req.Body != nil {
			req.Body.Close()
		}
		return nil, reality.ErrConfig
	}
	if req.Method != http.MethodConnect {
		req = req.Clone(req.Context())
		req.Host = t.client.reality.Name()
	}
	return monitoredRoundTrip(t.client.nodeMetrics, t.tlsTransport, req)
}
