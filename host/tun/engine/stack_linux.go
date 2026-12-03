//go:build linux

package engine

import (
	"context"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
)

// Serve runs a packet stack until cancellation. The caller owns the TUN fd.
func Serve(parent context.Context, fd int, mtu uint32, client *vetroff.Client, enableUDP bool, dns DNSPolicy, activate func(context.Context) (func() error, error)) error {
	ep, err := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: mtu})
	if err != nil {
		return err
	}
	return serveLink(parent, ep, client, enableUDP, dns, activate, func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	})
}
