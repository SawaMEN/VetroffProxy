package engine

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"sync"
	"testing"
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
