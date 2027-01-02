package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID         tcpip.NICID = 1
	flowLimit                 = 256
	idleUDP                   = 30 * time.Second
	halfCloseIdle             = 60 * time.Second
)

var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

var relayCopyBuffers = sync.Pool{
	New: func() any { return new([32 << 10]byte) },
}

func destination(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || id.LocalPort == 0 {
		return netip.AddrPort{}, false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip == ipv4Broadcast {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, id.LocalPort), true
}

func take(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// relayTCP preserves TCP half-close, and cancellation closes both directions.
func relayTCP(ctx context.Context, local, remote net.Conn, traffic flowTraffic) {
	stop := context.AfterFunc(ctx, func() {
		local.Close()
		remote.Close()
	})
	defer stop()
	defer local.Close()
	defer remote.Close()
	copyHalf := func(dst, src net.Conn, tx bool) {
		buf := relayCopyBuffers.Get().(*[32 << 10]byte)
		_, err := io.CopyBuffer(traffic.writer(dst, tx), src, buf[:])
		clear(buf[:])
		relayCopyBuffers.Put(buf)
		if err != nil {
			local.Close()
			remote.Close()
			return
		}
		if w, ok := dst.(interface{ CloseWrite() error }); ok {
			if err := w.CloseWrite(); err == nil {
				// Bound abandoned half-closed TCP flows so they cannot pin a
				// flow slot forever if the peer never finishes the reverse half.
				_ = dst.SetReadDeadline(time.Now().Add(halfCloseIdle))
				return
			}
		}
		dst.Close()
	}
	done := make(chan struct{})
	go func() {
		copyHalf(remote, local, true)
		close(done)
	}()
	copyHalf(local, remote, false)
	<-done
}

// A connected UDP endpoint has exactly one numeric destination. Keep the
// streaming association alive in both directions until idle or canceled.
func relayUDP(ctx context.Context, local net.Conn, client Backend, dst netip.AddrPort, traffic flowTraffic) {
	defer local.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Use the actual relay target (including DNS rewrites) once per flow.
	address := dst.String()
	maxPayload, err := vetroff.MaxUDPPayload(address)
	if err != nil {
		return
	}
	remote, err := client.OpenDatagrams(ctx)
	if err != nil {
		if traffic.udpEvents != nil && ctx.Err() == nil {
			traffic.udpEvents.openFailed.Add(1)
			traffic.udpEvents.recordOpen(err)
		}
		return
	}
	traffic.udpEvents.recordOpen(nil)
	defer remote.Close()
	stop := context.AfterFunc(ctx, func() { local.Close() })
	defer stop()

	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		for {
			d, err := remote.Receive(ctx)
			if err != nil {
				if traffic.udpEvents != nil && ctx.Err() == nil {
					traffic.udpEvents.receiveEnded.Add(1)
				}
				return
			}
			address, err := netip.ParseAddrPort(d.Address)
			if err != nil || netip.AddrPortFrom(address.Addr().Unmap(), address.Port()) != dst {
				continue
			}
			last.Store(time.Now().UnixNano())
			n, err := local.Write(d.Payload)
			traffic.add(n, false)
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		cancel()
		remote.Close()
		<-done
	}()
	// Reserve a sentinel byte to detect truncated datagrams. Dropping one
	// oversized packet must not close the association or count its bytes.
	buf := make([]byte, maxPayload+1)
	for {
		deadline := time.Unix(0, last.Load()).Add(idleUDP)
		if time.Until(deadline) <= 0 {
			return
		}
		local.SetReadDeadline(deadline)
		n, err := local.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, last.Load())) < idleUDP {
				continue
			}
			return
		}
		if n > maxPayload {
			if traffic.oversize != nil {
				traffic.oversize.Add(1)
			}
			continue
		}
		last.Store(time.Now().UnixNano())
		sendCtx, stopSend := context.WithTimeout(ctx, 5*time.Second)
		err = remote.Send(sendCtx, vetroff.Datagram{Address: address, Payload: buf[:n]})
		stopSend()
		if err != nil {
			if errors.Is(err, udpproto.ErrPacket) {
				continue
			}
			if traffic.udpEvents != nil && ctx.Err() == nil {
				traffic.udpEvents.sendFailed.Add(1)
			}
			return
		}
		traffic.add(n, true)
	}
}

func configureStack(s *stack.Stack, ep stack.LinkEndpoint) error {
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fmt.Errorf("enable TCP SACK: %s", err)
	}
	if err := s.CreateNIC(nicID, ep); err != nil {
		return fmt.Errorf("create NIC: %s", err)
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		return fmt.Errorf("enable spoofing: %s", err)
	}
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		return fmt.Errorf("enable promiscuous mode: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	return nil
}

// serveLink owns the stack; the platform adapter owns its packet device.
// run is invoked only after stack and routes are ready and must honor ctx.
func serveLink(parent context.Context, ep stack.LinkEndpoint, client Backend, enableUDP bool, dns DNSPolicy, activate func(context.Context) (func() error, error), run func(context.Context) error, traffic *TrafficStats) (result error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	var flows sync.WaitGroup
	defer func() {
		cancel()
		client.Close()
		s.Close()
		s.Wait()
		flows.Wait()
	}()
	slots := make(chan struct{}, flowLimit)
	tcpForward := tcp.NewForwarder(s, 0, flowLimit, func(r *tcp.ForwarderRequest) {
		dst, ok := destination(r.ID())
		if !ok || ctx.Err() != nil || !take(slots) {
			r.Complete(true)
			return
		}
		var queue waiter.Queue
		e, err := r.CreateEndpoint(&queue)
		r.Complete(err != nil)
		if err != nil {
			<-slots
			return
		}
		flows.Add(1)
		go func() {
			defer flows.Done()
			defer func() { <-slots }()
			local := gonet.NewTCPConn(&queue, e)
			defer local.Close()
			dialCtx, stop := context.WithTimeout(ctx, 15*time.Second)
			remote, dialErr := client.DialContext(dialCtx, "tcp", dns.target(dst).String())
			stop()
			if dialErr != nil {
				return
			}
			relayTCP(ctx, local, remote, traffic.flow(dst, false))
		}()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForward.HandlePacket)
	if enableUDP {
		udpForward := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
			dst, ok := destination(r.ID())
			observed := traffic.observeUDP(dst)
			if !ok || ctx.Err() != nil || !take(slots) {
				if observed != nil {
					observed.rejected.Add(1)
				}
				return false
			}
			var queue waiter.Queue
			e, err := r.CreateEndpoint(&queue)
			if err != nil {
				<-slots
				if observed != nil {
					observed.rejected.Add(1)
				}
				return false
			}
			flows.Add(1)
			go func() {
				defer flows.Done()
				defer func() { <-slots }()
				relayUDP(ctx, gonet.NewUDPConn(&queue, e), client, dns.target(dst), traffic.flow(dst, true))
			}()
			return true
		})
		s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForward.HandlePacket)
	}
	if err := configureStack(s, ep); err != nil {
		return err
	}
	cleanup, err := activate(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err := cleanup(); err != nil {
			result = errors.Join(result, err)
		}
	}()
	log.Print("TUN stack initialized; server connectivity is not verified")
	return run(ctx)
}
