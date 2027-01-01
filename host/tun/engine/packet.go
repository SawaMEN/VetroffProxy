package engine

import (
	"context"
	"errors"
	"fmt"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// PacketDevice reads and writes one raw IP packet. Both operations must
// honor context cancellation; ownership remains with the platform adapter.
type PacketDevice interface {
	ReadPacket(context.Context) ([]byte, error)
	WritePacket(context.Context, []byte) error
}

func packetProtocol(data []byte) (tcpip.NetworkProtocolNumber, bool) {
	if len(data) == 0 {
		return 0, false
	}
	switch data[0] >> 4 {
	case 4:
		return header.IPv4ProtocolNumber, len(data) >= header.IPv4MinimumSize
	case 6:
		return header.IPv6ProtocolNumber, len(data) >= header.IPv6MinimumSize
	default:
		return 0, false
	}
}

func pumpPackets(parent context.Context, ep *channel.Endpoint, device PacketDevice) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan error, 2)
	go func() {
		for {
			data, err := device.ReadPacket(ctx)
			if err != nil {
				done <- err
				return
			}
			proto, ok := packetProtocol(data)
			if !ok {
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			ep.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}()
	go func() {
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				done <- ctx.Err()
				return
			}
			view := pkt.ToView()
			err := device.WritePacket(ctx, view.AsSlice())
			view.Release()
			pkt.DecRef()
			if err != nil {
				done <- err
				return
			}
		}
	}()
	err := <-done
	cancel()
	<-done
	if parent.Err() != nil {
		return nil
	}
	if err == nil {
		return errors.New("packet pump stopped unexpectedly")
	}
	return fmt.Errorf("packet pump failed: %w", err)
}

// ServePackets is the portable alternative to the Linux fd-based endpoint.
// A bounded channel keeps queued outbound packets from growing unboundedly.
func ServePackets(ctx context.Context, device PacketDevice, mtu uint32, client *vetroff.Client, enableUDP bool, dns DNSPolicy, activate func(context.Context) (func() error, error)) error {
	return ServePacketsBackend(ctx, device, mtu, clientBackend{client}, enableUDP, dns, activate)
}

// ServePacketsBackend is the portable entry for a separately owned transport.
func ServePacketsBackend(ctx context.Context, device PacketDevice, mtu uint32, client Backend, enableUDP bool, dns DNSPolicy, activate func(context.Context) (func() error, error)) error {
	if device == nil || client == nil || mtu < 1280 || mtu > 9000 {
		return errors.New("invalid packet device or MTU")
	}
	ep := channel.New(1024, mtu, "")
	defer ep.Close()
	return serveLink(ctx, ep, client, enableUDP, dns, activate, func(ctx context.Context) error {
		return pumpPackets(ctx, ep, device)
	}, nil)
}
