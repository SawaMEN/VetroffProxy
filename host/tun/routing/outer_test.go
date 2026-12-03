package routing

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
)

func TestPinnedOuter(t *testing.T) {
	var lookups int
	var attempts []string
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		lookups++
		if network != "ip" || host != "server.example" {
			t.Fatal(network, host)
		}
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}, nil
	}
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		attempts = append(attempts, network+" "+address)
		if network == "tcp6" {
			return nil, errors.New("no IPv6")
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	outer, err := PrepareOuter(context.Background(), "https://server.example", []string{"https://203.0.113.1:8443"}, lookup, dial)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := outer(context.Background(), "tcp", "server.example:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if lookups != 1 || !reflect.DeepEqual(attempts, []string{"tcp6 [2001:db8::1]:443", "tcp4 192.0.2.1:443"}) {
		t.Fatal(lookups, attempts)
	}
	for _, addr := range []string{"other.example:443", "server.example:444"} {
		if _, err := outer(context.Background(), "tcp", addr); err == nil {
			t.Fatal("unconfigured origin accepted")
		}
	}
	if len(attempts) != 2 || lookups != 1 {
		t.Fatal("unexpected lookup or connection")
	}
}
