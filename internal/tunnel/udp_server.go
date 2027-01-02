package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/access"
	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

// A deliberately bounded one-request/one-response UDP relay. It does not
// claim connectionless streaming semantics, NAT mapping, or UDP-over-QUIC.
const udpPath = "/.well-known/vetroff-udp-v1"

func (s *Server) serveUDP(w http.ResponseWriter, r *http.Request) {
	if !s.acquireTunnel() {
		http.Error(w, "server busy", http.StatusServiceUnavailable)
		return
	}
	defer s.activeTunnels.Add(-1)

	// The budget includes body upload: an authenticated slow sender must not
	// retain an admission slot indefinitely before resolution even starts.
	ctx, cancel := context.WithTimeout(r.Context(), min(s.timeout(), 3*time.Second))
	defer cancel()
	stopBody := context.AfterFunc(ctx, func() { _ = r.Body.Close() })
	defer stopBody()

	data, err := io.ReadAll(io.LimitReader(r.Body, udpproto.MaxDatagram+1))
	if err != nil {
		http.Error(w, "invalid datagram", http.StatusBadRequest)
		return
	}
	if len(data) > udpproto.MaxDatagram {
		http.Error(w, "datagram too large", http.StatusRequestEntityTooLarge)
		return
	}
	packet, err := udpproto.Parse(data)
	if err != nil {
		http.Error(w, "invalid datagram", http.StatusBadRequest)
		return
	}
	if !access.AllowUDP(ctx, false) {
		http.Error(w, "UDP rate limited", http.StatusTooManyRequests)
		return
	}
	conn, ip, err := s.dialUDPResolved(ctx, packet.Host, packet.Port)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, access.ErrLimited) || errors.Is(err, access.ErrQuota) {
			status = http.StatusTooManyRequests
		}
		http.Error(w, "destination unavailable", status)
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(min(s.timeout(), 3*time.Second)))
	if _, err := conn.Write(packet.Data); err != nil {
		http.Error(w, "datagram send failed", http.StatusBadGateway)
		return
	}
	response := make([]byte, udpproto.MaxDatagram)
	n, err := conn.Read(response)
	if err != nil {
		ne, timeout := err.(net.Error)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || (timeout && ne.Timeout()) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "datagram read failed", http.StatusBadGateway)
		return
	}
	if !access.AllowUDP(ctx, true) {
		http.Error(w, "UDP rate limited", http.StatusTooManyRequests)
		return
	}
	payload, err := udpproto.Encode(udpproto.Packet{Host: ip.String(), Port: packet.Port, Data: response[:n]})
	if err != nil {
		http.Error(w, "datagram response too large", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (s *Server) resolveUDP(ctx context.Context, host string) (netip.Addr, error) {
	addrs, err := s.resolveUDPAll(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	return addrs[0], nil
}

func (s *Server) resolveUDPAll(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if s.AllowPrivate || safePublicIP(ip) {
			return []netip.Addr{ip}, nil
		}
		return nil, errors.New("UDP destination prohibited")
	}
	if host == "" || strings.ContainsAny(host, "/\\\x00\r\n\t @?#") {
		return nil, errors.New("invalid UDP target")
	}
	resolver := s.destinationResolver()
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	permitted := make([]netip.Addr, 0, len(addrs))
	for _, ip := range addrs {
		ip = ip.Unmap()
		if s.AllowPrivate || safePublicIP(ip) {
			permitted = append(permitted, ip)
		}
	}
	if len(permitted) == 0 {
		return nil, errors.New("UDP destination prohibited")
	}
	return permitted, nil
}

// dialUDPResolved filters and pins DNS addresses, falling back across resolved
// address families (e.g. IPv6 -> IPv4 on IPv4-only exits) if dialing fails.
func (s *Server) dialUDPResolved(ctx context.Context, host string, port uint16) (net.Conn, netip.Addr, error) {
	addrs, err := s.resolveUDPAll(ctx, host)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	portStr := strconv.Itoa(int(port))
	var lastErr error
	for _, ip := range addrs {
		dest := net.JoinHostPort(ip.String(), portStr)
		conn, dialErr := s.dialUDPTarget(ctx, dest)
		if dialErr == nil {
			return conn, ip, nil
		}
		lastErr = dialErr
		if errors.Is(dialErr, access.ErrLimited) || errors.Is(dialErr, access.ErrQuota) || ctx.Err() != nil {
			return nil, netip.Addr{}, dialErr
		}
	}
	return nil, netip.Addr{}, lastErr
}
