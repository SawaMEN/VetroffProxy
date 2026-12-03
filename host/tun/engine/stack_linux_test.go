//go:build linux

package engine

import (
	"context"
	"net"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestDestination(t *testing.T) {
	id := stack.TransportEndpointID{LocalAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), LocalPort: 443}
	got, ok := destination(id)
	if !ok || got.String() != "192.0.2.1:443" {
		t.Fatalf("destination %s, %v", got, ok)
	}
	id.LocalAddress = tcpip.AddrFrom16([16]byte{0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	if _, ok := destination(id); !ok {
		t.Fatal("IPv6 rejected")
	}
	id.LocalPort = 0
	if _, ok := destination(id); ok {
		t.Fatal("zero port accepted")
	}
}

func TestRelayTCPCancel(t *testing.T) {
	a, b := net.Pipe()
	c, d := net.Pipe()
	defer b.Close()
	defer d.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		relayTCP(ctx, a, c)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not stop")
	}
}

func TestFlowLimit(t *testing.T) {
	slots := make(chan struct{}, 1)
	if !take(slots) || take(slots) {
		t.Fatal("incorrect slot limit")
	}
	<-slots
	if !take(slots) {
		t.Fatal("slot not reusable")
	}
}
