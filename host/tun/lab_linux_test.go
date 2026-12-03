//go:build linux && !android

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/contract"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
)

// This fixture runs only as a separate process in the isolated WAN namespace.
// No real server, public DNS, Internet access or user credentials are needed.
func TestTUNLabServer(t *testing.T) {
	dir := os.Getenv("VETROFF_TUN_LAB_DIR")
	if dir == "" {
		t.Skip("network namespace fixture")
	}
	for _, addr := range []string{"198.18.0.2:18080", "[fd00:1822:1::2]:18080"} {
		tcpListener, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer tcpListener.Close()
		go func(l net.Listener) {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					c.SetDeadline(time.Now().Add(20 * time.Second))
					_, _ = io.Copy(c, c)
				}(conn)
			}
		}(tcpListener)
		udpListener, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer udpListener.Close()
		go func(c net.PacketConn) {
			buf := make([]byte, 65535)
			for {
				n, peer, err := c.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = c.WriteTo(buf[:n], peer)
			}
		}(udpListener)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("192.0.2.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	creds := vetroff.Credentials{Username: "test", Password: "namespace-only-test"}
	handler, err := vetroff.NewServer(vetroff.ServerConfig{
		RequireProtocolNegotiation: true,
		Credentials:                creds,
		AllowPrivateDestinations:   true,
		EnableUDP:                  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener.Close()
	server.Listener, err = net.Listen("tcp4", "192.0.2.1:18443")
	if err != nil {
		t.Fatal(err)
	}
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	server.StartTLS()
	defer server.Close()
	link, err := profile.Encode(profile.Config{
		Version: 1, Servers: []string{server.URL},
		Username: creds.Username, Password: creds.Password,
		Transport: "h2-connect", TLSBackend: "go", ProtocolPolicy: contract.ProtocolStrict,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "link"), []byte(link+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	<-ctx.Done()
}
