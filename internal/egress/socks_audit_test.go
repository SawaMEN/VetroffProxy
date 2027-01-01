package egress

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestSOCKS5UDPAssociatePinsRemoteIP(t *testing.T) {
	// Real UDP echo relay bound strictly on 127.0.0.1.
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	udpPort := relay.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 2048)
		for {
			n, peer, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n > 0 {
				_, _ = relay.WriteToUDP(buf[:n], peer)
			}
		}
	}()

	startMock := func(bndIP [4]byte) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					var greet [3]byte
					if _, err := io.ReadFull(c, greet[:]); err != nil {
						return
					}
					_, _ = c.Write([]byte{5, 0})
					var req [10]byte
					if _, err := io.ReadFull(c, req[:]); err != nil {
						return
					}
					reply := []byte{5, 0, 0, 1, bndIP[0], bndIP[1], bndIP[2], bndIP[3], 0, 0}
					binary.BigEndian.PutUint16(reply[8:10], uint16(udpPort))
					_, _ = c.Write(reply)
					_, _ = io.Copy(io.Discard, c)
				}(conn)
			}
		}()
		return ln.Addr().String()
	}

	// 1. Spoofed link-local BND.ADDR (169.254.1.1) must be rejected (no pivot).
	spoofAddr := startMock([4]byte{169, 254, 1, 1})
	pSpoof, err := New("socks5://"+spoofAddr, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if conn, err := pSpoof.DialContext(ctx, "udp", "8.8.8.8:53"); err == nil {
		conn.Close()
		t.Fatal("accepted spoofed link-local BND.ADDR in UDP ASSOCIATE")
	}

	// 2. Unspecified BND.ADDR (0.0.0.0) pins to proxy's remote IP (127.0.0.1).
	okAddr := startMock([4]byte{0, 0, 0, 0})
	pOK, err := New("socks5://"+okAddr, "")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pOK.DialContext(ctx, "udp", "8.8.8.8:53")
	if err != nil {
		t.Fatalf("UDP associate with 0.0.0.0 BND.ADDR failed: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("UDP write failed: %v", err)
	}
	got := make([]byte, 64)
	n, err := conn.Read(got)
	if err != nil || string(got[:n]) != "ping" {
		t.Fatalf("UDP relay did not pin to proxy remote IP: got (%q, %v)", string(got[:n]), err)
	}
}
