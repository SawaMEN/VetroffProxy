package engine

import (
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestDestinationAndNumericPacketRejectNonRoutable(t *testing.T) {
	for _, addr := range []tcpip.Address{
		tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		tcpip.AddrFrom4([4]byte{169, 254, 1, 1}),
		tcpip.AddrFrom4([4]byte{255, 255, 255, 255}),
		tcpip.AddrFrom4([4]byte{0, 0, 0, 0}),
		tcpip.AddrFrom4([4]byte{224, 0, 0, 1}),
		tcpip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
		tcpip.AddrFrom16([16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
	} {
		id := stack.TransportEndpointID{LocalAddress: addr, LocalPort: 443}
		if got, ok := destination(id); ok {
			t.Errorf("destination accepted non-routable %s", got)
		}
	}

	for _, bad := range []string{
		"127.0.0.1:53",
		"169.254.1.1:53",
		"255.255.255.255:53",
		"[::1]:53",
		"[fe80::1]:53",
	} {
		if _, err := numericPacket(bad, []byte("x")); err == nil {
			t.Errorf("numericPacket accepted non-routable %q", bad)
		}
	}
}
