package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
)

// Exercise both real senders with an inner UDP exchange. In particular,
// reach the Rust parameter parser for every Neqo algorithm/startup pair.
func TestCongestionQUICProfiles(t *testing.T) {
	backend := "quic-go"
	if neqo.Available {
		backend = "neqo"
	}
	for _, p := range congestion.Profiles("en", []string{backend}) {
		if p.Transport != "quic" || !p.Available {
			continue
		}
		if p.RequiresMbps {
			p.ID += ":20"
		}
		t.Run(backend+"/"+p.ID, func(t *testing.T) {
			target := startUDPEcho(t)
			s := &Server{Username: "alice", Password: "secret", AllowPrivate: true, EnableUDP: true, QUICCongestion: p.ID}
			endpoint, udp := pairedNativeEndpoint(t, s)
			endpoint.EnableHTTP2 = true
			endpoint.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			endpoint.StartTLS()
			t.Cleanup(endpoint.Close)
			startNativeH3On(t, endpoint, s, udp)
			c, err := NewClient(endpoint.URL, "alice", "secret", "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(c.Close)
			c.EnableUDP = true
			c.tlsConfig.RootCAs.AddCert(endpoint.Certificate())
			if neqo.Available {
				err = c.ConfigureMozillaProfiles("h3-post", "", "", MozillaProfiles{}, false, 2*time.Second)
			} else {
				if err = c.SetTLSBackend("go"); err == nil {
					err = c.SetTransport("h3-post")
				}
				if err == nil {
					err = c.SetQUICBackend(backend, false, 2*time.Second)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = c.SetCongestion("", p.ID); err != nil {
				t.Fatal(err)
			}
			old := c.transport
			if err = c.SetCongestion("", "unknown"); !errors.Is(err, congestion.ErrQUIC) || c.transport != old {
				t.Fatal("invalid update replaced pool", err)
			}
			if err = c.SetCongestion("reno", p.ID); !errors.Is(err, congestion.ErrNoTCP) {
				t.Fatal("TCP without fallback", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			d := Datagram{Address: target.LocalAddr().String(), Payload: []byte("QUIC congestion echo")}
			got, err := c.ExchangeUDP(ctx, d)
			if err != nil || !bytes.Equal(got.Payload, d.Payload) {
				t.Fatal("UDP over HTTP/3", err)
			}
			if status := c.TransportStatus(); status.QUICCongestion != congestion.Canonical(p.ID) || status.LastRoute != "h3" {
				t.Fatal(status)
			}
		})
	}
}
