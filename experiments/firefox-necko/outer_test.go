package firefox

import (
	"context"
	"net"
	"testing"
)

func TestOuterOriginPreflight(t *testing.T) {
	host := &OuterDialer{DialContext: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("dial during preflight")
		return nil, net.ErrClosed
	}}
	cfg := Config{Server: "https://first.example", Username: "u", Password: "p", Outer: host}
	if err := cfg.ValidateManaged(); err != nil {
		t.Fatal(err)
	}
	host.Fallbacks = []string{"https://FIRST.example:443"}
	if cfg.ValidateManaged() == nil {
		t.Fatal("duplicate origin")
	}
	host.Fallbacks = []string{"https://second.example:8443"}
	cfg.Server = "https://192.0.2.1"
	if cfg.ValidateManaged() == nil {
		t.Fatal("IP cannot be verified against a substituted loopback address")
	}
	cfg.ServerName = "first.example"
	if err := cfg.ValidateManaged(); err != nil {
		t.Fatal(err)
	}
	routes, err := outerTargets(cfg, host.Fallbacks)
	if err != nil || routes[0].policy.SNI != "first.example" || routes[1].policy.SNI != "second.example" || routes[1].target != "second.example:8443" {
		t.Fatal("endpoint identity mismatch", err)
	}
}
