package tunnel

import (
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"testing"
)

func TestTLSClientProfileRejectsGoAndUnknownNamesWithoutStateChange(t *testing.T) {
	c, err := NewClient("https://example.org", "alice", "secret", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	old := c.transport
	names := []string{"unknown"}
	err = c.SetTLSBackend("go")
	if buildinfo.MozillaOnly {
		if err == nil || c.transport != old {
			t.Fatal("Mozilla accepted Go TLS or changed state")
		}
	} else {
		if err != nil {
			t.Fatal(err)
		}
		old = c.transport
		names = append(names, "firefox-158", "firefox-162")
	}
	for _, name := range names {
		if err = c.SetTLSClientProfile(name); err == nil || c.tlsClientProfile != "" || c.transport != old {
			t.Fatal("failed transition changed state", name, err)
		}
	}
}
