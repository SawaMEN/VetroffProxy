//go:build !mozilla

package vetroff

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestVATSDK(t *testing.T) {
	cfg := ClientConfig{Transport: "vat", ServerURL: "https://127.0.0.1:443", TLSBackend: "go", Credentials: Credentials{Username: "alice", Password: "secret"}}
	link, err := ClientConfigToLink(cfg)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ClientConfigFromLink(link)
	if err != nil || !imported.Bond || imported.EnableUDP || imported.Transport != "vat" {
		t.Fatalf("bad VAT link: %v", err)
	}
	c, err := NewClientFromLink(link)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if s := c.Status(); s.Transport != "vat" || s.H3Fallback != "h2" || s.QUICBackend != "quic-go" {
		t.Fatalf("bad status %+v", s)
	}
	for _, change := range []func(*ClientConfig){
		func(c *ClientConfig) { c.H3Fallback = "none" }, func(c *ClientConfig) { c.Engine = "necko" }, func(c *ClientConfig) { c.UDPStreaming = true }, func(c *ClientConfig) { c.EnableUDP, c.UDPMultiNode = true, true },
		func(c *ClientConfig) { c.RequireProtocolNegotiation = true }, func(c *ClientConfig) { c.Padding = true },
	} {
		bad := cfg
		change(&bad)
		if _, err := ClientConfigToLink(bad); err == nil {
			t.Fatal("exported incompatible VAT settings")
		}
		if client, err := NewClient(bad); err == nil {
			client.Close()
			t.Fatal("accepted incompatible VAT settings")
		}
	}
	s, err := NewServer(ServerConfig{BondHub: true, Credentials: cfg.Credentials})
	if err != nil || s.core.Bond == nil {
		t.Fatalf("hub %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestVATSocketOwner(t *testing.T) {
	cfg := ClientConfig{Transport: "vat", ServerURL: "https://127.0.0.1:443", TLSBackend: "go", Credentials: Credentials{Username: "alice", Password: "secret"}}
	var udp, tcp atomic.Int32
	refused := errors.New("host refused TCP")
	cfg.OuterDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "udp" || network == "udp4" {
			udp.Add(1)
			return nil, syscall.ENETUNREACH
		}
		tcp.Add(1)
		return nil, refused
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = c.DialContext(ctx, "tcp", "example.invalid:443")
	if !errors.Is(err, refused) || udp.Load() != 1 || tcp.Load() != 1 {
		t.Fatalf("host dial UDP=%d TCP=%d err=%v", udp.Load(), tcp.Load(), err)
	}
	cfg.OuterDialContext = nil
	cfg.ProtectSocket = func(fd int) bool { return false }
	protected, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer protected.Close()
	_, err = protected.DialContext(ctx, "tcp", "example.invalid:443")
	if !errors.Is(err, ErrSocketProtection) || protected.Status().H2Selected != 0 {
		t.Fatalf("socket protection %v", err)
	}
}

func TestVATUDPSDKRoundTrip(t *testing.T) {
	cfg := ClientConfig{Transport: "vat", ServerURL: "https://127.0.0.1:443", TLSBackend: "go", Credentials: Credentials{Username: "alice", Password: "secret"}, EnableUDP: true, UDPStreaming: true}
	for _, discover := range []bool{false, true} {
		cfg.BondDiscover = discover
		link, err := ClientConfigToLink(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ClientConfigFromLink(link)
		if err != nil || !got.Bond || !got.EnableUDP || !got.UDPStreaming || got.BondDiscover != discover {
			t.Fatal("VAT UDP import", err)
		}
		if err = ValidateClientLink(link); err != nil {
			t.Fatal(err)
		}
	}
}
