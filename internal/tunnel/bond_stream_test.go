package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

func combinationHub(t *testing.T, server, lanes bool) *Client {
	t.Helper()
	s := &Server{Username: "alice", Password: "secret", AllowPrivate: true, Padding: server, AdaptivePadding: server, EnableUDP: server}
	hub := s.NewBondHub()
	s.Bond = hub
	t.Cleanup(func() { _ = hub.Close() })
	c, _ := udpFixture(t, s)
	other := setupEndpoint(t, c, s)
	if err := c.SetFallbackServers([]string{other.URL}); err != nil {
		t.Fatal(err)
	}
	c.BondLanes = lanes
	c.EnableUDP, c.UDPStreaming = true, true
	return c
}

func TestBondStreamPadding(t *testing.T) {
	target := testDestination(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	for _, mode := range []string{paddingVersion, adaptivePaddingVersion, combinedPaddingVersion} {
		t.Run(mode, func(t *testing.T) {
			c := combinationHub(t, true, mode != paddingVersion)
			c.Padding = mode != adaptivePaddingVersion
			c.AdaptivePadding = mode != paddingVersion
			c.TrafficShaping, c.AdaptiveFragmentation = c.AdaptivePadding, c.AdaptivePadding
			if err := c.EnableBond(); err != nil {
				t.Fatal(err)
			}
			conn, err := c.DialContext(t.Context(), "tcp", target)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			for i := range 12 {
				data := bytes.Repeat([]byte{byte(i)}, i+1)
				if i == 10 {
					data = bytes.Repeat([]byte("bond-echo"), 32000)
				}
				done := make(chan error, 1)
				go func() { _, err := conn.Write(data); done <- err }()
				got := make([]byte, len(data))
				if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(data, got) {
					t.Fatal(i, err)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("half close: %v", err)
			}
		})
	}
}

func TestBondStreamUDP(t *testing.T) {
	target := startUDPEcho(t)
	c := combinationHub(t, true, true)
	c.Padding, c.AdaptivePadding = true, true
	if err := c.EnableBond(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	msg := Datagram{Address: target.LocalAddr().String(), Payload: []byte("hello")}
	if reply, err := c.ExchangeUDP(ctx, msg); err != nil || !bytes.Equal(reply.Payload, msg.Payload) {
		t.Fatal(reply, err)
	}
	u, err := c.OpenUDP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	for i := range 5 {
		msg.Payload = bytes.Repeat([]byte{byte(i)}, 110*i)
		if err := u.Send(ctx, msg); err != nil {
			t.Fatal(err)
		}
		reply, err := u.Receive(ctx)
		if err != nil || !bytes.Equal(msg.Payload, reply.Payload) {
			t.Fatal(i, err)
		}
	}
	control, bind, status := udpAssociation(t, c)
	defer control.Close()
	if status != 0 {
		t.Fatal(status)
	}
	socket, err := net.DialUDP("udp4", nil, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = socket.SetDeadline(time.Now().Add(4 * time.Second))
	sendStreamTestPacket(t, socket, target.LocalAddr().(*net.UDPAddr).Port, "bond-socks")
	buf := make([]byte, 1232)
	n, err := socket.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	p, err := udpproto.Parse(buf[:n])
	if err != nil || string(p.Data) != "bond-socks" {
		t.Fatal(err)
	}
}

func TestBondExtensionsRequireHubOptIn(t *testing.T) {
	c := combinationHub(t, false, false)
	c.Padding = true
	if err := c.EnableBond(); err != nil {
		t.Fatal(err)
	}
	target := testDestination(t, func(c net.Conn) { t.Error("unnegotiated exit dial") })
	if conn, err := c.DialContext(t.Context(), "tcp", target); err == nil {
		conn.Close()
		t.Fatal("missing padding confirmation")
	}
	if conn, err := c.OpenUDP(t.Context()); err == nil {
		conn.Close()
		t.Fatal("UDP disabled at hub")
	}
}
