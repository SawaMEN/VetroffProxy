package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"

	vetroff "github.com/SawaMEN/VetroffProxy"
)

// TrafficStats counts application payload delivered to the relay or to TUN.
// DNS is a port-53 subset, not a DNS correctness or leak measurement.
type TrafficStats struct {
	tcp4, tcp6, udp4, udp6, dns trafficPair
	udp443                      udpFlowStats
	oversize4, oversize6        atomic.Uint64
}

// UDP/443 observations are diagnostic only; the destination may not be QUIC.
type udpFlowStats struct {
	openResults [6]atomic.Uint64

	attempts, rejected, openFailed, sendFailed, receiveEnded atomic.Uint64
	payload                                                  trafficPair
}

// The index order is internal; JSON uses fixed descriptive keys.
const (
	udpOpened = iota
	udpCapacity
	udpTimeout
	udpRejected
	udpIPCClosed
	udpOther
)

func (s *udpFlowStats) recordOpen(err error) {
	if s == nil {
		return
	}
	var timeout net.Error
	switch {
	case err == nil:
		s.openResults[udpOpened].Add(1)
	case errors.Is(err, vetroff.ErrCapacity):
		s.openResults[udpCapacity].Add(1)
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		s.openResults[udpTimeout].Add(1)
	case errors.Is(err, errNeckoUDPRejected):
		s.openResults[udpRejected].Add(1)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed):
		s.openResults[udpIPCClosed].Add(1)
	default:
		s.openResults[udpOther].Add(1)
	}
}

func (s *udpFlowStats) openSnapshot() map[string]uint64 {
	return map[string]uint64{
		"opened":     s.openResults[udpOpened].Load(),
		"capacity":   s.openResults[udpCapacity].Load(),
		"timeout":    s.openResults[udpTimeout].Load(),
		"rejected":   s.openResults[udpRejected].Load(),
		"ipc_closed": s.openResults[udpIPCClosed].Load(),
		"other":      s.openResults[udpOther].Load(),
	}
}

type udpFlowTotals struct {
	Attempts     uint64 `json:"attempts"`
	Rejected     uint64 `json:"rejected"`
	OpenFailed   uint64 `json:"open_failed"`
	SendFailed   uint64 `json:"send_failed"`
	ReceiveEnded uint64 `json:"receive_ended"`
	TX           uint64 `json:"tx"`
	RX           uint64 `json:"rx"`
}

func (s *udpFlowStats) snapshot() udpFlowTotals {
	p := s.payload.snapshot()
	return udpFlowTotals{s.attempts.Load(), s.rejected.Load(), s.openFailed.Load(), s.sendFailed.Load(), s.receiveEnded.Load(), p.TX, p.RX}
}

func (s *TrafficStats) observeUDP(dst netip.AddrPort) *udpFlowStats {
	if s == nil || dst.Port() != 443 {
		return nil
	}
	s.udp443.attempts.Add(1)
	return &s.udp443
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

type udpDropped struct {
	IPv4 uint64 `json:"ipv4"`
	IPv6 uint64 `json:"ipv6"`
}

// JSON publishes only aggregate counters, never addresses or content.
func (s *TrafficStats) JSON() string {
	if s == nil {
		return "{}"
	}
	b, _ := json.Marshal(struct {
		TCP4        trafficTotals     `json:"tcp4"`
		TCP6        trafficTotals     `json:"tcp6"`
		UDP4        trafficTotals     `json:"udp4"`
		UDP6        trafficTotals     `json:"udp6"`
		DNS         trafficTotals     `json:"dns53"`
		UDP443      udpFlowTotals     `json:"udp443"`
		UDP443Open  map[string]uint64 `json:"udp443_open"`
		UDPOversize udpDropped        `json:"udp_oversize_drops"`
	}{s.tcp4.snapshot(), s.tcp6.snapshot(), s.udp4.snapshot(), s.udp6.snapshot(), s.dns.snapshot(), s.udp443.snapshot(), s.udp443.openSnapshot(), udpDropped{s.oversize4.Load(), s.oversize6.Load()}})
	return string(b)
}

type flowTraffic struct {
	pair, dns, udp443 *trafficPair
	udpEvents         *udpFlowStats
	oversize          *atomic.Uint64
}

func (s *TrafficStats) flow(dst netip.AddrPort, udp bool) flowTraffic {
	if s == nil {
		return flowTraffic{}
	}
	f := flowTraffic{pair: &s.tcp4}
	if udp {
		f.pair, f.oversize = &s.udp4, &s.oversize4
		if dst.Addr().Is6() {
			f.pair, f.oversize = &s.udp6, &s.oversize6
		}
	} else if dst.Addr().Is6() {
		f.pair = &s.tcp6
	}
	if udp && dst.Port() == 443 {
		f.udp443 = &s.udp443.payload
		f.udpEvents = &s.udp443
	}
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
		if f.udp443 != nil {
			f.udp443.tx.Add(uint64(n))
		}
		if f.dns != nil {
			f.dns.tx.Add(uint64(n))
		}
	} else {
		f.pair.rx.Add(uint64(n))
		if f.udp443 != nil {
			f.udp443.rx.Add(uint64(n))
		}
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
