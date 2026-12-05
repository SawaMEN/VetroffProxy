package engine

import (
	"context"
	"net"

	vetroff "github.com/SawaMEN/VetroffProxy"
)

// DatagramStream is an owned, bidirectional relay association.
type DatagramStream interface {
	Send(context.Context, vetroff.Datagram) error
	Receive(context.Context) (vetroff.Datagram, error)
	Close() error
}

// Backend is the transport boundary of the packet stack. The stack owns
// Close after successful handoff. No direct network fallback is permitted.
type Backend interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	OpenDatagrams(context.Context) (DatagramStream, error)
	Close() error
}

type clientBackend struct {
	*vetroff.Client
}

func (c clientBackend) OpenDatagrams(ctx context.Context) (DatagramStream, error) {
	return c.Client.OpenUDP(ctx)
}
