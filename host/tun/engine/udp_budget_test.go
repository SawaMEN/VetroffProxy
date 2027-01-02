package engine

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
)

type budgetBackend struct {
	Backend
	opens int
	sent  []int
}

func (b *budgetBackend) OpenDatagrams(context.Context) (DatagramStream, error) {
	b.opens++
	return b, nil
}
func (b *budgetBackend) Send(_ context.Context, d vetroff.Datagram) error {
	b.sent = append(b.sent, len(d.Payload))
	return nil
}
func (b *budgetBackend) Receive(ctx context.Context) (vetroff.Datagram, error) {
	<-ctx.Done()
	return vetroff.Datagram{}, ctx.Err()
}
func (b *budgetBackend) Close() error { return nil }

func TestRelayUDPSizeBudget(t *testing.T) {
	var stats TrafficStats
	for _, tc := range []struct {
		addr  string
		limit int
	}{
		{"192.0.2.1:53", 1222}, {"[2001:db8::1]:443", 1210},
	} {
		dst := netip.MustParseAddrPort(tc.addr)
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		app, local := net.Pipe()
		b := new(budgetBackend)
		done := make(chan struct{})
		go func() {
			defer close(done)
			relayUDP(ctx, local, b, dst, stats.flow(dst, true))
		}()
		// Each pipe write fits in a single Read, including the sentinel byte.
		for _, n := range []int{tc.limit, tc.limit + 1, 17} {
			if _, err := app.Write(make([]byte, n)); err != nil {
				app.Close()
				cancel()
				t.Fatal(err)
			}
		}
		app.Close()
		<-done
		cancel()
		if b.opens != 1 || !slices.Equal(b.sent, []int{tc.limit, 17}) {
			t.Fatalf("destination %s opened %d times, sent %v", tc.addr, b.opens, b.sent)
		}
	}
	var got struct {
		Drops udpDropped    `json:"udp_oversize_drops"`
		UDP4  trafficTotals `json:"udp4"`
		UDP6  trafficTotals `json:"udp6"`
	}
	if err := json.Unmarshal([]byte(stats.JSON()), &got); err != nil || got.Drops != (udpDropped{IPv4: 1, IPv6: 1}) || got.UDP4.TX != 1239 || got.UDP6.TX != 1227 {
		t.Fatalf("bad TUN counters: %s (%v)", stats.JSON(), err)
	}
}
