//go:build neqo && cgo && linux && (amd64 || (android && arm64))

package neqo

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// Eight queued packets, one reader and one actor. Ownership moves through
// channels; a slot is reusable only after the synchronous native call returns.
// This bounds receive storage at ten full-size UDP datagrams per connection.
type datagram struct {
	data [65535]byte
	n    int
}

func datagramPool() chan *datagram {
	free := make(chan *datagram, 10)
	slots := new([10]datagram)
	for i := range slots {
		free <- &slots[i]
	}
	return free
}

// A wildcard socket must pass the destination of each packet to Neqo and
// select the same address for replies, including on dual-stack listeners.
type serverSocket struct {
	net.PacketConn
	bound netip.AddrPort
	wild  *net.UDPConn
}

type serverPacket struct {
	packet        *datagram
	remote, local netip.AddrPort
	err           error
}

func makeServerSocket(c net.PacketConn) (*serverSocket, error) {
	addr, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || addr.Port == 0 || !addr.AddrPort().IsValid() || addr.Zone != "" {
		return nil, errors.New("Neqo requires a local UDP address without a zone")
	}
	bound := netip.AddrPortFrom(addr.AddrPort().Addr().Unmap(), uint16(addr.Port))
	s := &serverSocket{PacketConn: c, bound: bound}
	if !bound.Addr().IsUnspecified() {
		return s, nil
	}
	s.wild, ok = c.(*net.UDPConn)
	if !ok {
		return nil, errors.New("Neqo wildcard listeners require UDP packet information")
	}
	raw, err := s.wild.SyscallConn()
	if err != nil {
		return nil, err
	}
	var optErr error
	err = raw.Control(func(fd uintptr) {
		if bound.Addr().Is6() {
			optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
			if optErr != nil {
				return
			}
			var only int
			only, optErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY)
			if only != 0 || optErr != nil {
				return
			}
		}
		optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
	})
	if err != nil || optErr != nil {
		return nil, errors.Join(err, optErr)
	}
	return s, nil
}

func (s *serverSocket) read(packet *datagram, control []byte) serverPacket {
	p := serverPacket{packet: packet, local: s.bound}
	if s.wild == nil {
		var remote net.Addr
		packet.n, remote, p.err = s.ReadFrom(packet.data[:])
		if addr, ok := remote.(*net.UDPAddr); ok {
			p.remote = addr.AddrPort()
		}
	} else {
		var n, flags int
		packet.n, n, flags, p.remote, p.err = s.wild.ReadMsgUDPAddrPort(packet.data[:], control)
		if p.err != nil || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			packet.n = 0
			return p
		}
		var dst net.IP
		if p.remote.Addr().Unmap().Is4() {
			var cm ipv4.ControlMessage
			if cm.Parse(control[:n]) == nil {
				dst = cm.Dst
			}
		} else {
			var cm ipv6.ControlMessage
			if cm.Parse(control[:n]) == nil {
				dst = cm.Dst
			}
		}
		ip, ok := netip.AddrFromSlice(dst)
		if !ok || !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
			packet.n = 0
			return p
		}
		p.local = netip.AddrPortFrom(ip.Unmap(), s.bound.Port())
	}
	if !p.remote.IsValid() || p.remote.Addr().Zone() != "" || p.remote.Port() == 0 {
		packet.n = 0
		return p
	}
	p.remote = netip.AddrPortFrom(p.remote.Addr().Unmap(), p.remote.Port())
	return p
}

func (s *serverSocket) receive(ctx context.Context, free chan *datagram, input chan<- serverPacket) {
	control := make([]byte, 256)
	for {
		var packet *datagram
		select {
		case packet = <-free:
		case <-ctx.Done():
			return
		}
		p := s.read(packet, control)
		if p.err != nil {
			// A transient per-peer ICMP error on a shared UDP server socket
			// must not crash the entire HTTP/3 server.
			if errors.Is(p.err, unix.ENETUNREACH) || errors.Is(p.err, unix.EHOSTUNREACH) ||
				errors.Is(p.err, unix.ECONNREFUSED) || errors.Is(p.err, unix.EMSGSIZE) ||
				errors.Is(p.err, unix.ENOBUFS) {
				free <- packet
				continue
			}
		} else if packet.n == 0 {
			free <- packet
			continue
		}
		select {
		case input <- p:
		case <-ctx.Done():
			return
		}
		if p.err != nil {
			return
		}
	}
}

func (s *serverSocket) send(data []byte, remote, local netip.AddrPort) error {
	var err error
	if s.wild == nil {
		_, err = s.WriteTo(data, net.UDPAddrFromAddrPort(remote))
	} else {
		var control []byte
		if local.Addr().Is4() {
			control = (&ipv4.ControlMessage{Src: local.Addr().AsSlice()}).Marshal()
		} else {
			control = (&ipv6.ControlMessage{Src: local.Addr().AsSlice()}).Marshal()
		}
		_, _, err = s.wild.WriteMsgUDPAddrPort(data, control, remote)
	}
	// A single path or peer must not take all other connections down.
	if errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.EHOSTUNREACH) ||
		errors.Is(err, unix.ECONNREFUSED) || errors.Is(err, unix.EMSGSIZE) || errors.Is(err, unix.ENOBUFS) {
		return nil
	}
	return err
}
