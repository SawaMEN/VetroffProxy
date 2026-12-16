package vetroff_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
)

func TestOuterDialerRejectsUnsupportedCarriers(t *testing.T) {
	dial := (&net.Dialer{}).DialContext
	for _, config := range []vetroff.ClientConfig{
		{TLSBackend: "nss", Transport: "h3-connect"},
		{TLSBackend: "nss", Transport: "xhttp-stream-one"},
		{TLSBackend: "nss", Engine: "necko"},
		{TLSBackend: "nss", Engine: "auto", NeckoBundle: "/explicit-bundle"},
		{TLSBackend: "go", Engine: "mozilla"},
		{TLSBackend: "go", Transport: "h3-post"},
		{TLSBackend: "go", Transport: "wss"},
		{TLSBackend: "go", Engine: "necko"},
		{TLSBackend: "go", Bond: true},
	} {
		config.ServerURL = "https://example.org"
		config.Credentials = vetroff.Credentials{Username: "test", Password: "test"}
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

func TestOuterDialerDefaultsToNSSOrFailsClosed(t *testing.T) {
	for _, engine := range []string{"", "builtin", "auto", "mozilla"} {
		var calls atomic.Int32
		client, err := vetroff.NewClient(vetroff.ClientConfig{
			Engine: engine, ServerURL: "https://example.org",
			Credentials: vetroff.Credentials{Username: "test", Password: "test"},
			OuterDialContext: func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, nil
			},
		})
		if !buildinfo.NSSAvailable {
			if err == nil || client != nil {
				if client != nil {
					client.Close()
				}
				t.Fatalf("engine %q silently substituted legacy TLS without NSS", engine)
			}
		} else {
			if err != nil {
				t.Fatalf("engine %q rejected an NSS dialer: %v", engine, err)
			}
			status := client.Status()
			client.Close()
			if status.TLSBackend != "nss" || status.Transport != "h2-connect" {
				t.Fatalf("engine %q did not choose NSS HTTP/2: %+v", engine, status)
			}
		}
		if calls.Load() != 0 {
			t.Fatal("client setup opened an outer socket")
		}
	}
}
