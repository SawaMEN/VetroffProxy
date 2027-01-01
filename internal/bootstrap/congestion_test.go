package bootstrap

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/congestion"
)

func TestCongestionSetup(t *testing.T) {
	o := fixture(t, "main.example")
	o.QUICCongestion = "newreno"
	if err := Generate(o); !errors.Is(err, congestion.ErrNoQUIC) {
		t.Fatal("QUIC on a TCP-only server", err)
	}
	if _, err := os.Stat(o.Output); !os.IsNotExist(err) {
		t.Fatal("failed setup wrote a file")
	}
	o.Transport = "h3-post"
	if congestion.ValidateTCP("reno") == nil {
		o.TCPCongestion = "reno"
	}
	if err := Generate(o); err != nil {
		t.Fatal(err)
	}
	c, err := ReadServer(filepath.Join(o.Output, "server.json"))
	if err != nil || c.TCPCongestion != o.TCPCongestion || c.QUICCongestion != "newreno" {
		t.Fatal("server policy lost", err)
	}
}
