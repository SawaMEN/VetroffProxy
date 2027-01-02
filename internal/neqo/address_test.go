package neqo

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestPacketAddressScratch(t *testing.T) {
	var buf [256]byte
	for _, s := range []string{"127.0.0.1:8080", "[::1]:9090", "[::ffff:192.0.2.1]:3000", "[2001:db8:0:1:2:3:4:5]:65535"} {
		a, b := netip.MustParseAddrPort(s), netip.MustParseAddrPort("[::]:443")
		want := putFields(a.String(), b.String())
		fn := func() {
			if !bytes.Equal(encodePacketAddresses(buf[:0], a, b), want) {
				t.Fatal("changed native input for", s)
			}
		}
		if n := testing.AllocsPerRun(1000, fn); n != 0 {
			t.Fatalf("address encoding allocated %f", n)
		}
	}
}
