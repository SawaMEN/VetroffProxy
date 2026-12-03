package routing

import (
	"errors"
	"math/bits"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func BoundDialer(index int) DialFunc {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	dialer.Control = func(network, _ string, raw syscall.RawConn) error {
		var sockErr error
		err := raw.Control(func(fd uintptr) {
			// Winsock UNICAST_IF is option 31 for both address families.
			// IPv4 uses network byte order, IPv6 uses host byte order.
			switch network {
			case "tcp4":
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(bits.ReverseBytes32(uint32(index))))
			case "tcp6":
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, 31, index)
			default:
				sockErr = errors.New("unsupported bound socket family")
			}
		})
		return errors.Join(err, sockErr)
	}
	return dialer.DialContext
}
