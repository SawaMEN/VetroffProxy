package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"sync"
	"testing"

	vetroff "github.com/SawaMEN/VetroffProxy"
)

func TestTrafficStats(t *testing.T) {
	var stats TrafficStats
	var out bytes.Buffer
	flow := stats.flow(netip.MustParseAddrPort("1.1.1.1:53"), false)
	if _, err := io.Copy(flow.writer(&out, true), bytes.NewBufferString("abc")); err != nil {
		t.Fatal(err)
	}
	flow.add(2, false)
	stats.flow(netip.MustParseAddrPort("[2001:4860::1]:443"), false).add(5, false)
	stats.flow(netip.MustParseAddrPort("1.1.1.1:53"), true).add(7, true)
	v6 := stats.flow(netip.MustParseAddrPort("[2606:4700:4700::1111]:53"), true)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v6.add(1, false)
		}()
	}
	wg.Wait()
	var got map[string]trafficTotals
	if err := json.Unmarshal([]byte(stats.JSON()), &got); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]trafficTotals{
		"tcp4":  {TX: 3, RX: 2},
		"tcp6":  {RX: 5},
		"udp4":  {TX: 7},
		"udp6":  {RX: 10},
		"dns53": {TX: 10, RX: 12},
	} {
		if got[k] != want {
			t.Fatalf("%s: got %+v want %+v", k, got[k], want)
		}
	}
	var disabled *TrafficStats
	disabled.flow(netip.MustParseAddrPort("1.1.1.1:53"), true).add(10, true)
	if disabled.JSON() != "{}" {
		t.Fatal("disabled counters reported traffic")
	}
}

func TestUDP443Diagnostic(t *testing.T) {
	var stats TrafficStats
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	if stats.observeUDP(netip.MustParseAddrPort("192.0.2.1:53")) != nil {
		t.Fatal("DNS counted as UDP/443")
	}
	events := stats.observeUDP(dst)
	events.openFailed.Add(1)
	stats.observeUDP(dst).rejected.Add(1)
	stats.observeUDP(dst)
	f := stats.flow(dst, true)
	f.add(1200, true)
	f.add(500, false)
	stats.flow(dst, false).add(5, true)
	f.udpEvents.sendFailed.Add(1)
	f.udpEvents.receiveEnded.Add(1)
	var got struct {
		UDP443 udpFlowTotals `json:"udp443"`
	}
	if err := json.Unmarshal([]byte(stats.JSON()), &got); err != nil {
		t.Fatal(err)
	}
	want := udpFlowTotals{Attempts: 3, Rejected: 1, OpenFailed: 1, SendFailed: 1, ReceiveEnded: 1, TX: 1200, RX: 500}
	if got.UDP443 != want {
		t.Fatalf("got %+v want %+v", got.UDP443, want)
	}
	var disabled *TrafficStats
	if disabled.observeUDP(dst) != nil {
		t.Fatal("disabled diagnostic observed flow")
	}
}

func TestUDP443OpenCategories(t *testing.T) {
	var stats TrafficStats
	f := stats.observeUDP(netip.MustParseAddrPort("192.0.2.1:443"))
	for _, err := range []error{nil, vetroff.ErrCapacity, context.DeadlineExceeded, errNeckoUDPRejected, io.ErrUnexpectedEOF, io.ErrShortWrite} {
		f.recordOpen(err)
	}
	var got struct {
		Open map[string]uint64 `json:"udp443_open"`
	}
	if err := json.Unmarshal([]byte(stats.JSON()), &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"opened", "capacity", "timeout", "rejected", "ipc_closed", "other"} {
		if got.Open[key] != 1 {
			t.Fatalf("%s: got %d want 1", key, got.Open[key])
		}
	}
	var disabled *udpFlowStats
	disabled.recordOpen(io.EOF)
}
