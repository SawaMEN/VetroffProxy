package vetroff_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	vetroff "github.com/SawaMEN/VetroffProxy"
)

func TestOuterDialerRejectsUnsupportedCarriers(t *testing.T) {
	dial := (&net.Dialer{}).DialContext
	for _, config := range []vetroff.ClientConfig{
		{TLSBackend: "nss", Transport: "h2-connect"},
		{TLSBackend: "go", Transport: "h3-post"},
		{TLSBackend: "go", Transport: "wss"},
		{TLSBackend: "go", Engine: "necko"},
		{TLSBackend: "go", Bond: true},
	} {
		config.OuterDialContext = dial
		if c, err := vetroff.NewClient(config); err == nil {
			c.Close()
			t.Fatal("unsupported outer dialer configuration accepted")
		}
	}
}

func TestOuterDialerPreservesTLSFailure(t *testing.T) {
	var calls atomic.Int32
	config := vetroff.ClientConfig{
		ServerURL: "https://127.0.0.1:443", TLSBackend: "go", Transport: "h2-connect",
		Credentials: vetroff.Credentials{Username: "test", Password: "test"},
		OuterDialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			calls.Add(1)
			a, b := net.Pipe()
			b.Close()
			return a, nil
		},
	}
	client, err := vetroff.NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if conn, err := client.DialContext(context.Background(), "tcp", "192.0.2.1:80"); err == nil {
		conn.Close()
		t.Fatal("TLS failure was accepted")
	}
	if calls.Load() == 0 {
		t.Fatal("outer dialer not used")
	}
}
