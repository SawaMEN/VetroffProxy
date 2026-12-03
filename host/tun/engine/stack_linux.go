//go:build linux

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID     tcpip.NICID = 1
	flowLimit             = 256
	idleUDP               = 30 * time.Second
)

func destination(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || id.LocalPort == 0 || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), id.LocalPort), true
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
func relayTCP(ctx context.Context, local, remote net.Conn) {
	stop := context.AfterFunc(ctx, func() {
		local.Close()
		remote.Close()
	})
	defer stop()
	defer local.Close()
	defer remote.Close()
	copyHalf := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err != nil {
			local.Close()
			remote.Close()
			return
		}
		if w, ok := dst.(interface{ CloseWrite() error }); ok {
			if err := w.CloseWrite(); err == nil {
				return
			}
		}
		dst.Close()
	}
	done := make(chan struct{})
	go func() {
		copyHalf(remote, local)
		close(done)
	}()
	copyHalf(local, remote)
	<-done
}

// A connected UDP endpoint has exactly one numeric destination. Keep the
// streaming association alive in both directions until idle or canceled.
func relayUDP(ctx context.Context, local *gonet.UDPConn, client *vetroff.Client, dst netip.AddrPort) {
	defer local.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	remote, err := client.OpenUDP(ctx)
	if err != nil {
		return
	}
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
				return
			}
			address, err := netip.ParseAddrPort(d.Address)
			if err != nil || netip.AddrPortFrom(address.Addr().Unmap(), address.Port()) != dst {
				continue
			}
			last.Store(time.Now().UnixNano())
			if _, err := local.Write(d.Payload); err != nil {
				return
			}
		}
	}()
	defer func() {
		cancel()
		remote.Close()
		<-done
	}()
	buf := make([]byte, vetroff.MaxUDPDatagram+1)
	for {
		local.SetReadDeadline(time.Now().Add(time.Second))
		n, err := local.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, last.Load())) < idleUDP {
				continue
			}
			return
		}
		if n > vetroff.MaxUDPDatagram {
			continue
		}
		last.Store(time.Now().UnixNano())
		sendCtx, stopSend := context.WithTimeout(ctx, 5*time.Second)
		err = remote.Send(sendCtx, vetroff.Datagram{Address: dst.String(), Payload: buf[:n]})
		stopSend()
		if err != nil {
			return
		}
	}
}

func configureStack(s *stack.Stack, ep stack.LinkEndpoint) error {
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

// Serve runs a packet stack until cancellation. The caller owns the TUN fd.
func Serve(parent context.Context, fd int, mtu uint32, client *vetroff.Client, enableUDP bool, dns DNSPolicy, activate func(context.Context) (func() error, error)) (result error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ep, err := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: mtu})
	if err != nil {
		return err
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer func() {
		cancel()
		client.Close()
		s.Close()
		s.Wait()
	}()
	slots := make(chan struct{}, flowLimit)
	tcpForward := tcp.NewForwarder(s, 0, flowLimit, func(r *tcp.ForwarderRequest) {
		dst, ok := destination(r.ID())
		if !ok || ctx.Err() != nil || !take(slots) {
			r.Complete(true)
			return
		}
		go func() {
			defer func() { <-slots }()
			var queue waiter.Queue
			e, err := r.CreateEndpoint(&queue)
			r.Complete(err != nil)
			if err != nil {
				return
			}
			local := gonet.NewTCPConn(&queue, e)
			defer local.Close()
			dialCtx, stop := context.WithTimeout(ctx, 15*time.Second)
			remote, dialErr := client.DialContext(dialCtx, "tcp", dns.target(dst).String())
			stop()
			if dialErr != nil {
				return
			}
			relayTCP(ctx, local, remote)
		}()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForward.HandlePacket)
	if enableUDP {
		udpForward := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
			dst, ok := destination(r.ID())
			if !ok || ctx.Err() != nil || !take(slots) {
				return false
			}
			var queue waiter.Queue
			e, err := r.CreateEndpoint(&queue)
			if err != nil {
				<-slots
				return false
			}
			go func() {
				defer func() { <-slots }()
				relayUDP(ctx, gonet.NewUDPConn(&queue, e), client, dns.target(dst))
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
	<-ctx.Done()
	return nil
}
