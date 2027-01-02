package vetroff

import "testing"

func TestMaxUDPPayload(t *testing.T) {
	for addr, want := range map[string]int{"192.0.2.1:53": 1222, "[::1]:443": 1210, "test.example:53": 1213} {
		if got, err := MaxUDPPayload(addr); err != nil || got != want {
			t.Errorf("%s: got %d, want %d, %v", addr, got, want, err)
		}
	}
	for _, invalid := range []string{"test:0", "[::1%bad]:123", "empty", "a b:53", "localhost:65536"} {
		if n, err := MaxUDPPayload(invalid); err == nil || n != 0 {
			t.Errorf("accepted %q", invalid)
		}
	}
}
