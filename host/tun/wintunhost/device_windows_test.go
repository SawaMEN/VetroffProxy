package wintunhost

import "testing"

func TestAdapterName(t *testing.T) {
	if err := validateName("VetrOFF TUN"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", " bad", "a\\b", "a\x00b", "a/b"} {
		if validateName(name) == nil {
			t.Errorf("accepted name %q", name)
		}
	}
}
