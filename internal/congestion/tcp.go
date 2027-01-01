package congestion

import (
	"context"
	"net"
	"syscall"
	"time"
)

// ValidateTCP checks the same socket option as the live carrier without
// connecting, binding a port, reading procfs or changing system defaults.
func ValidateTCP(id string) error {
	if Canonical(id) == "" {
		return nil
	}
	for _, p := range tcp {
		if id == p.id {
			return probe(id)
		}
	}
	return ErrTCP
}

// ApplyTCP also works on Linux listening sockets. Accepted connections
// inherit the listener policy. Explicit selections must never silently fail.
func ApplyTCP(socket any, id string) error {
	if Canonical(id) == "" {
		return nil
	}
	conn, ok := socket.(syscall.Conn)
	if !ok {
		return ErrUnavailable
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return ErrUnavailable
	}
	return apply(raw, id)
}

func apply(raw syscall.RawConn, id string) error {
	var result error
	if err := raw.Control(func(fd uintptr) { result = set(fd, id) }); err != nil {
		return ErrUnavailable
	}
	return result
}

type DialFunc = func(context.Context, string, string) (net.Conn, error)

// TCPDial wraps only the TCP branch. A nil QUIC dialer must stay nil so
// quic-go keeps its native ECN and packet I/O support.
func TCPDial(dial DialFunc, id string) DialFunc {
	if Canonical(id) == "" {
		return dial
	}
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second,
			Control: func(_, _ string, raw syscall.RawConn) error { return apply(raw, id) }}
		return d.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err == nil {
			err = ApplyTCP(c, id)
		}
		if err != nil {
			if c != nil {
				_ = c.Close()
			}
			return nil, err
		}
		return c, nil
	}
}
