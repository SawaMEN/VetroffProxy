package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

func TestPacketProtocol(t *testing.T) {
	v4, v6 := make([]byte, 20), make([]byte, 40)
	v4[0], v6[0] = 0x45, 0x60
	if p, ok := packetProtocol(v4); !ok || p != header.IPv4ProtocolNumber {
		t.Fatal("IPv4 not recognized")
	}
	if p, ok := packetProtocol(v6); !ok || p != header.IPv6ProtocolNumber {
		t.Fatal("IPv6 not recognized")
	}
	for _, data := range [][]byte{nil, {0x70}, v4[:19], v6[:39]} {
		if _, ok := packetProtocol(data); ok {
			t.Fatal("accepted invalid packet")
		}
	}
}

type failedDevice struct{}

func (failedDevice) ReadPacket(context.Context) ([]byte, error) {
	return nil, errors.New("device closed")
}

func (failedDevice) WritePacket(ctx context.Context, _ []byte) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestPacketPumpFailure(t *testing.T) {
	ep := channel.New(4, 1500, "")
	defer ep.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := pumpPackets(ctx, ep, failedDevice{}); err == nil {
		t.Fatal("device error was lost")
	}
}
