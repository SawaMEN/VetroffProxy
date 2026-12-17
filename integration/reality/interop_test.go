//go:build nss && cgo && linux

// The upstream server and its transitive dependencies live only in this test
// module. Both the reference target and the proxy are loopback listeners.
package interoperability

import (
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	id "github.com/SawaMEN/VetroffProxy/internal/realityidentity"
	xtls "github.com/xtls/reality"
	"log"
)

func TestRealityNSSClientXTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	target.TLS = &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}
	target.StartTLS()
	defer target.Close()
	const name = "test.example"
	identity, err := id.GenerateIdentity(false)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := identity.Client(identity.ShortIDs[0])
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(identity.PrivateKey)
	priv, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := id.ParseShortID(pub.ShortID)
	cfg := &xtls.Config{Type: "tcp", Dest: target.Listener.Addr().String(), DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, PrivateKey: priv, ServerNames: map[string]bool{name: true}, ShortIds: map[[8]byte]bool{sid: true}, MaxTimeDiff: time.Minute, NextProtos: []string{"h2"}}
	xtls.DetectPostHandshakeRecordsLens(cfg)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		raw, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(11 * time.Second))
		secure, err := xtls.Server(ctx, raw, cfg)
		if err != nil {
			done <- err
			return
		}
		defer secure.Close()
		_, err = secure.Write([]byte("verified"))
		done <- err
	}()
	client, err := reality.NewClient(name, pub)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := nsstls.WrapRealityStream(ctx, raw, client)
	if err != nil {
		select {
		case serverErr := <-done:
			t.Fatalf("client %v server %v", err, serverErr)
		case <-ctx.Done():
			t.Fatal(err)
		}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(11 * time.Second))
	var data [8]byte
	if _, err := io.ReadFull(conn, data[:]); err != nil || string(data[:]) != "verified" {
		t.Fatalf("exchange %q %v", data, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
