//go:build linux

package engine

import (
	"context"
	"errors"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
)

// Serve runs a packet stack until cancellation. The caller owns the TUN fd.
func Serve(parent context.Context, fd int, mtu uint32, client *vetroff.Client, enableUDP bool, dns DNSPolicy, activate func(context.Context) (func() error, error)) error {
	return ServeBackend(parent, fd, mtu, clientBackend{client}, enableUDP, dns, activate)
}

// ServeBackend accepts a separately owned transport. Device routing remains
// the responsibility of the platform host; this does not protect sockets.
func ServeBackend(parent context.Context, fd int, mtu uint32, client Backend, enableUDP bool, dns DNSPolicy, activate func(context.Context) (func() error, error)) error {
	return ServeBackendWithTraffic(parent, fd, mtu, client, enableUDP, dns, activate, nil)
}

// ServeBackendWithTraffic optionally counts relayed application payload.
func ServeBackendWithTraffic(parent context.Context, fd int, mtu uint32, client Backend, enableUDP bool, dns DNSPolicy, activate func(context.Context) (func() error, error), traffic *TrafficStats) error {
	if client == nil {
		return errors.New("invalid TUN backend")
	}
	ep, err := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: mtu})
	if err != nil {
		return err
	}
	return serveLinkWithTraffic(parent, ep, client, enableUDP, dns, activate, func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	}, traffic)
}
