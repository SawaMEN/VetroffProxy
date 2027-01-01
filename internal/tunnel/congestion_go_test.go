//go:build !mozilla

package tunnel

import (
	"net"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/apernet/quic-go"
)

func TestCongestionGoFallback(t *testing.T) {
	for _, id := range []string{"", "prague", "bbr", "brutal:20"} {
		cfg := quicConfig(id)
		if cfg.ChromeParrot || cfg.Allow0RTT || cfg.EnableDatagrams {
			t.Fatal("sender changed TLS or datagram policy")
		}
	}
	if quicConfig("prague").CongestionControl != quic.CongestionControlPrague ||
		quicConfig("newreno").CongestionControl != quic.CongestionControlNewReno ||
		quicConfig("").CongestionControl != quic.CongestionControlNewReno {
		t.Fatal("wrong quic-go controller")
	}
	s := &Server{Username: "alice", Password: "secret", AllowPrivate: true, EnableUDP: true}
	c, start := goH3Fixture(t, "h3-post", true, s)
	tcp := ""
	if congestion.ValidateTCP("reno") == nil {
		tcp = "reno"
	}
	if err := c.SetCongestion(tcp, "prague"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetOuterDialer((&net.Dialer{}).DialContext); err == nil {
		t.Fatal("Prague accepted without ECN-capable socket")
	}
	c.EnableUDP = true
	target := startUDPEcho(t)
	d := Datagram{Address: target.LocalAddr().String(), Payload: []byte("recovery")}
	for _, route := range []string{"h2", "h3"} {
		if route == "h3" {
			start()
			c.NotifyNetworkChange()
		}
		got, err := c.ExchangeUDP(t.Context(), d)
		if err != nil || string(got.Payload) != "recovery" {
			t.Fatal(route, err)
		}
		if status := c.TransportStatus(); status.LastRoute != route || status.TCPCongestion != tcp || status.QUICCongestion != "prague" {
			t.Fatal(status)
		}
	}
}
