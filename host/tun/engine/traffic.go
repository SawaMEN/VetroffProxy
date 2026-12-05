package engine

import (
	"encoding/json"
	"io"
	"net/netip"
	"sync/atomic"
)

// TrafficStats counts application payload delivered to the relay or to TUN.
// DNS is a port-53 subset, not a DNS correctness or leak measurement.
type TrafficStats struct {
	tcp4, tcp6, udp4, udp6, dns trafficPair
}

type trafficPair struct {
	tx, rx atomic.Uint64
}

type trafficTotals struct {
	TX uint64 `json:"tx"`
	RX uint64 `json:"rx"`
}

func (p *trafficPair) snapshot() trafficTotals {
	return trafficTotals{TX: p.tx.Load(), RX: p.rx.Load()}
}

// JSON publishes only aggregate byte counters, never addresses or content.
func (s *TrafficStats) JSON() string {
	if s == nil {
		return "{}"
	}
	b, _ := json.Marshal(struct {
		TCP4 trafficTotals `json:"tcp4"`
		TCP6 trafficTotals `json:"tcp6"`
		UDP4 trafficTotals `json:"udp4"`
		UDP6 trafficTotals `json:"udp6"`
		DNS  trafficTotals `json:"dns53"`
	}{s.tcp4.snapshot(), s.tcp6.snapshot(), s.udp4.snapshot(), s.udp6.snapshot(), s.dns.snapshot()})
	return string(b)
}

type flowTraffic struct {
	pair, dns *trafficPair
}

func (s *TrafficStats) flow(dst netip.AddrPort, udp bool) flowTraffic {
	if s == nil {
		return flowTraffic{}
	}
	p := &s.tcp4
	if dst.Addr().Is6() {
		p = &s.tcp6
	}
	if udp {
		p = &s.udp4
		if dst.Addr().Is6() {
			p = &s.udp6
		}
	}
	f := flowTraffic{pair: p}
	if dst.Port() == 53 {
		f.dns = &s.dns
	}
	return f
}

func (f flowTraffic) add(n int, tx bool) {
	if n <= 0 || f.pair == nil {
		return
	}
	if tx {
		f.pair.tx.Add(uint64(n))
		if f.dns != nil {
			f.dns.tx.Add(uint64(n))
		}
	} else {
		f.pair.rx.Add(uint64(n))
		if f.dns != nil {
			f.dns.rx.Add(uint64(n))
		}
	}
}

type trafficWriter struct {
	io.Writer
	flow flowTraffic
	tx   bool
}

func (w trafficWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.flow.add(n, w.tx)
	return n, err
}

func (f flowTraffic) writer(w io.Writer, tx bool) io.Writer {
	if f.pair == nil {
		return w
	}
	return trafficWriter{Writer: w, flow: f, tx: tx}
}
