// Package testnet provides loopback socket fixtures for integration tests.
package testnet

import (
	"fmt"
	"net"
)

// ListenPair reserves TCP and UDP on the same loopback port. Choose a UDP
// port first because the OS can reserve different ephemeral ranges for UDP
// and TCP (notably on Windows). Keep both handles until the caller closes them.
func ListenPair() (net.Listener, net.PacketConn, error) {
	var last error
	for range 32 {
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, nil, err
		}
		tcp, err := net.Listen("tcp4", udp.LocalAddr().String())
		if err == nil {
			return tcp, udp, nil
		}
		last = err
		_ = udp.Close()
	}
	return nil, nil, fmt.Errorf("cannot reserve paired loopback ports: %w", last)
}
