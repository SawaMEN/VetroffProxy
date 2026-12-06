package tunnel

import (
	"fmt"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

func TestUDPReplyGuardMatchesSingleRequestPolicy(t *testing.T) {
	for _, host := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1", "fe80::1%eth0", "example.com"} {
		var guard udpReplyGuard
		request := udpproto.Packet{Host: host, Port: 443, Data: []byte("not retained")}
		guard.remember(request)
		guard.remember(request)
		if len(guard.requests) != 1 {
			t.Fatal("duplicate request changed the bounded allowlist")
		}
		for _, replyHost := range []string{"192.0.2.1", "::ffff:192.0.2.1", "192.0.2.2", "2001:db8::1", "fe80::1%eth0", "example.com"} {
			for _, port := range []uint16{53, 443} {
				reply := udpproto.Packet{Host: replyHost, Port: port}
				if got, want := guard.matchesPacket(reply), udpReplyMatchesRequest(request, reply); got != want {
					t.Fatalf("request %s, reply %s:%d: got %v want %v", host, replyHost, port, got, want)
				}
			}
		}
		if guard.matches([]byte{0, 0, 0}) {
			t.Fatal("malformed wire accepted")
		}
	}
}

func TestUDPReplyGuardBoundedEviction(t *testing.T) {
	var guard udpReplyGuard
	for i := 1; i <= maxUDPReplyDestinations+1; i++ {
		guard.remember(udpproto.Packet{Host: fmt.Sprintf("192.0.2.%d", i), Port: 443})
	}
	if len(guard.requests) != maxUDPReplyDestinations {
		t.Fatal("allowlist grew beyond limit")
	}
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"192.0.2.1", false},
		{"192.0.2.2", true},
		{"192.0.2.65", true},
		{"192.0.2.66", false},
	} {
		wire, err := udpproto.Encode(udpproto.Packet{Host: tc.host, Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		if got := guard.matches(wire); got != tc.want {
			t.Fatalf("%s: got %v want %v", tc.host, got, tc.want)
		}
	}
}

func BenchmarkUDPReplyGuard(b *testing.B) {
	var guard udpReplyGuard
	for i := 1; i <= maxUDPReplyDestinations; i++ {
		guard.remember(udpproto.Packet{Host: fmt.Sprintf("192.0.2.%d", i), Port: 443})
	}
	reply := udpproto.Packet{Host: "192.0.2.64", Port: 443}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !guard.matchesPacket(reply) {
			b.Fatal("expected admitted origin")
		}
	}
}
