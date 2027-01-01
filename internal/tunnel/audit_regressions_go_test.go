//go:build !mozilla

package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestGoH3FallbackOuterDialSkipsLocalDNS(t *testing.T) {
	var dialed string
	fb := newGoH3Fallback(&tls.Config{MinVersion: tls.VersionTLS13}, quicSettings{timeout: time.Second}, func(_ context.Context, network, addr string) (net.Conn, error) {
		dialed = network + ":" + addr
		return nil, errors.New("expected-outer-dial")
	})
	g := fb.h3.acquire()
	defer fb.h3.release(g, false)
	p := g.pool.(*goH3Pool)
	u, _ := url.Parse("https://unresolvable.invalid:443/")
	_, err := p.check(context.Background(), u)
	if err == nil || !strings.Contains(err.Error(), "expected-outer-dial") {
		t.Fatalf("goH3Pool.check failed before calling outer dialer: %v", err)
	}
	if dialed != "udp:unresolvable.invalid:443" {
		t.Fatalf("unexpected outer dial target %q", dialed)
	}
}
