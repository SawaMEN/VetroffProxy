package tunnel

import (
	"crypto/tls"
	"net/http"

	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
)

// ConfigureReality is single-origin and cannot install a conventional TLS
// identity pool. Keep subsequent XHTTP settings changes on the same backend.
func (c *Client) ConfigureReality(cfg *reality.Client, mode, receive string) error {
	if cfg == nil || c.reality != nil || c.managed != nil || c.CACertFile != "" || c.bondClient != nil || c.bondDiscovery != nil ||
		len(c.fallbackServers) > 0 {
		return reality.ErrConfig
	}
	if p, ok := c.transport.(*identityPool); ok && len(p.nodePolicies) > 0 {
		return reality.ErrConfig
	}
	oldMode, oldProfile := c.nativeTransport, c.h2ReceiveProfile
	c.reality, c.nativeTransport, c.h2ReceiveProfile = cfg, mode, receive
	if err := c.SetTLSBackend("nss"); err != nil {
		c.reality, c.nativeTransport, c.h2ReceiveProfile = nil, oldMode, oldProfile
		return err
	}
	c.SetEngineStatus("mozilla", mode, "nss", "none", "none")
	return nil
}

func (c *Client) installReality(backend string) error {
	mode := c.nativeTransport
	if backend != "nss" || c.identity != (tlsidentity.Policy{}) || c.tlsClientProfile != "" ||
		c.quic.backend != "" || c.quic.fallback || c.quic.timeout != 0 ||
		(mode != "h2-connect" && mode != "h2-post" && !xhttp.IsMode(mode)) {
		return reality.ErrConfig
	}
	outer, err := nsstls.NewRealityTransport(c.reality, c.h2ReceiveProfile, c.outerDial)
	if err != nil {
		return err
	}
	var transport tlsTransport = observedTransport{tlsTransport: outer, status: c.status, route: "h2"}
	if mode == "h2-post" {
		transport = postTransport{tlsTransport: transport, host: c.reality.Name()}
	} else if xhttp.IsMode(mode) {
		transport = newXHTTPWithOuter(mode, &tls.Config{ServerName: c.reality.Name()}, basicAuth(c.Username, c.Password), c.xhttpSettings, transport)
	}
	c.transport.CloseIdleConnections()
	c.backend = backend
	c.transport = realityOrigin{transport, c.ServerURL.Scheme + "://" + c.ServerURL.Host}
	return nil
}

type realityOrigin struct {
	tlsTransport
	origin string
}

func (t realityOrigin) RoundTrip(req *http.Request) (*http.Response, error) {
	if !sameIdentityOrigin(t.origin, req.URL.Scheme+"://"+req.URL.Host) {
		return nil, reality.ErrConfig
	}
	return t.tlsTransport.RoundTrip(req)
}
