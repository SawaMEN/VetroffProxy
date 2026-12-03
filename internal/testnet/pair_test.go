package testnet

import "testing"

func TestListenPairReservesBothProtocols(t *testing.T) {
	seen := make(map[string]bool)
	for range 8 {
		tcp, udp, err := ListenPair()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = tcp.Close()
			_ = udp.Close()
		})
		address := tcp.Addr().String()
		if address != udp.LocalAddr().String() || seen[address] {
			t.Fatalf("unexpected paired address: %s, %s", address, udp.LocalAddr())
		}
		seen[address] = true
	}
}
