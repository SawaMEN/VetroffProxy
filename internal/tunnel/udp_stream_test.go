package tunnel

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

func sendStreamTestPacket(t *testing.T, c *net.UDPConn, port int, text string) {
	t.Helper()
	wire, err := udpproto.Encode(udpproto.Packet{Host: "127.0.0.1", Port: uint16(port), Data: []byte(text)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(wire); err != nil {
		t.Fatal(err)
	}
}

func TestUDPStreamMultiplexDestinations(t *testing.T) {
	a, b := startUDPEcho(t), startUDPEcho(t)
	c, _ := udpFixture(t, &Server{Username: "alice", Password: "secret", EnableUDP: true, AllowPrivate: true})
	c.EnableUDP, c.UDPStreaming = true, true
	control, bind, status := udpAssociation(t, c)
	defer control.Close()
	if status != 0 {
		t.Fatalf("SOCKS UDP denied %d", status)
	}
	udp, err := net.DialUDP("udp4", nil, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(4 * time.Second))
	ap, bp := a.LocalAddr().(*net.UDPAddr).Port, b.LocalAddr().(*net.UDPAddr).Port
	for _, msg := range []struct {
		port int
		data string
	}{
		{ap, "a-1"}, {bp, "b-1"}, {ap, "a-2"}, {bp, "b-2"}, {ap, ""},
	} {
		sendStreamTestPacket(t, udp, msg.port, msg.data)
	}
	got := map[string]int{}
	for i := 0; i < 5; i++ {
		buf := make([]byte, udpproto.MaxDatagram+1)
		n, err := udp.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		p, err := udpproto.Parse(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		if p.Port != uint16(ap) && p.Port != uint16(bp) {
			t.Fatalf("unsolicited port %d", p.Port)
		}
		got[string(p.Data)]++
	}
	for _, msg := range []string{"a-1", "b-1", "a-2", "b-2", ""} {
		if got[msg] != 1 {
			t.Fatalf("%s: expected once, got %v", msg, got)
		}
	}
}

func TestUDPStreamMultipleRepliesPerDatagram(t *testing.T) {
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		var buf [128]byte
		for {
			n, peer, err := target.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			_, _ = target.WriteToUDP([]byte("reply-1"), peer)
			_, _ = target.WriteToUDP([]byte("reply-2"), peer)
		}
	}()
	c, _ := udpFixture(t, &Server{Username: "alice", Password: "secret", EnableUDP: true, AllowPrivate: true})
	c.EnableUDP, c.UDPStreaming = true, true
	control, bind, status := udpAssociation(t, c)
	defer control.Close()
	if status != 0 {
		t.Fatalf("SOCKS denied %d", status)
	}
	udp, err := net.DialUDP("udp4", nil, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(4 * time.Second))
	sendStreamTestPacket(t, udp, target.LocalAddr().(*net.UDPAddr).Port, "query")
	var responses []string
	for len(responses) < 2 {
		var buf [udpproto.MaxDatagram + 1]byte
		n, err := udp.Read(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		packet, err := udpproto.Parse(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		responses = append(responses, string(packet.Data))
	}
	if !(responses[0] == "reply-1" && responses[1] == "reply-2") {
		t.Fatalf("lost async replies: %v", responses)
	}
}

func TestUDPStreamAuthorizationAndOptIn(t *testing.T) {
	s := &Server{Username: "alice", Password: "secret", EnableUDP: true}
	for _, tt := range []struct {
		label         string
		authenticated bool
		enabled       bool
	}{
		{"missing credentials", false, true}, {"disabled", true, false},
	} {
		s.EnableUDP = tt.enabled
		req := httptest.NewRequest(http.MethodPost, "https://example.org"+udpStreamPath, bytes.NewBuffer(nil))
		req.ProtoMajor = 2
		if tt.authenticated {
			req.Header.Set("Proxy-Authorization", basicAuth("alice", "secret"))
		}
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("%s: unexpected status %d", tt.label, rr.Code)
		}
	}
}

// Exercise real IPv6 UDP sockets behind the authenticated local H2 server.
// This does not depend on a public IPv6-capable VPS or external network.
func TestUDPStreamIPv6LoopbackRoundTrip(t *testing.T) {
	target, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer target.Close()
	go func() {
		var buf [udpproto.MaxDatagram + 1]byte
		for {
			n, peer, err := target.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			_, _ = target.WriteToUDP(buf[:n], peer)
		}
	}()
	client, _ := udpFixture(t, &Server{Username: "alice", Password: "secret", EnableUDP: true, AllowPrivate: true})
	client.EnableUDP, client.UDPStreaming = true, true
	control, bind, status := udpAssociation(t, client)
	defer control.Close()
	if status != 0 {
		t.Fatalf("SOCKS UDP denied: %d", status)
	}
	udp, err := net.DialUDP("udp4", nil, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
	port := uint16(target.LocalAddr().(*net.UDPAddr).Port)
	for i := 0; i < 8; i++ {
		payload := bytes.Repeat([]byte{byte(i), 0xff}, 600)
		wire, err := udpproto.Encode(udpproto.Packet{Host: "::1", Port: port, Data: payload})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := udp.Write(wire); err != nil {
			t.Fatal(err)
		}
		var buf [udpproto.MaxDatagram + 1]byte
		n, err := udp.Read(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		reply, err := udpproto.Parse(buf[:n])
		if err != nil || reply.Host != "::1" || reply.Port != port || !bytes.Equal(reply.Data, payload) {
			t.Fatalf("IPv6 UDP reply %d mismatch: %v", i, err)
		}
	}
}

// Repeated datagrams to one destination must reuse the same server-side UDP
// socket. The tuple-key change must not alter destination-flow identity.
func TestUDPStreamReusesDestinationSocket(t *testing.T) {
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	client, _ := udpFixture(t, &Server{Username: "alice", Password: "secret", EnableUDP: true, AllowPrivate: true})
	client.EnableUDP, client.UDPStreaming = true, true
	control, bind, status := udpAssociation(t, client)
	defer control.Close()
	if status != 0 {
		t.Fatalf("SOCKS UDP denied: %d", status)
	}
	socket, err := net.DialUDP("udp4", nil, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = socket.SetDeadline(time.Now().Add(5 * time.Second))
	_ = target.SetDeadline(time.Now().Add(5 * time.Second))
	port := target.LocalAddr().(*net.UDPAddr).Port
	var first string
	for i := 0; i < 12; i++ {
		sendStreamTestPacket(t, socket, port, "query")
		var buf [udpproto.MaxDatagram + 1]byte
		n, peer, err := target.ReadFromUDP(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = peer.String()
		} else if peer.String() != first {
			t.Fatal("destination socket changed during association")
		}
		if string(buf[:n]) != "query" {
			t.Fatal("request payload corrupted")
		}
		if _, err := target.WriteToUDP(buf[:n], peer); err != nil {
			t.Fatal(err)
		}
		n, err = socket.Read(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		packet, err := udpproto.Parse(buf[:n])
		if err != nil || packet.Host != "127.0.0.1" || packet.Port != uint16(port) || string(packet.Data) != "query" {
			t.Fatalf("invalid reply: %v", err)
		}
	}
}
