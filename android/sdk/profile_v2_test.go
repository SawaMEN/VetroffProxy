package androidsdk

import (
	"bytes"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
)

type denySocket struct{ calls atomic.Int32 }

func (d *denySocket) Protect(fd int32) bool {
	if fd >= 0 {
		d.calls.Add(1)
	}
	return false
}

// Exercise the mobile facade, including its SOCKS listener and the callback
// contract, without requiring a remote server or any non-loopback traffic.
func TestMobileV2(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	if err := reality.Generate(dir, "private.example"); err != nil {
		t.Fatal(err)
	}
	id, err := reality.ReadClientConfig(filepath.Join(dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	link, err := CreateRealityLink("https://127.0.0.1:1", "alice", "sensitive", "h2-connect", id.ServerName, id.PublicKey, id.ShortID, "firefox-162")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewProtectedSession(link, nil); err == nil {
		t.Fatal("nil protector accepted")
	}
	qr, err := LinkQRCodePNG(link)
	if err != nil || !bytes.HasPrefix(qr, []byte("\x89PNG")) {
		t.Fatal("QR rendering failed")
	}
	err = ValidateLink(link)
	if !nsstls.RealityAvailable() {
		if err == nil {
			t.Fatal("REALITY accepted without runtime support")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	p := new(denySocket)
	s, err := NewProtectedSession(link, p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	info := s.StatusJSON()
	if !strings.Contains(info, `"security":"reality"`) || !strings.Contains(info, `"browser_profile":"firefox-162"`) || strings.Contains(info, "sensitive") || strings.Contains(info, id.PublicKey) {
		t.Fatal("incorrect or unsafe diagnostics")
	}
	port, err := s.StartSOCKS()
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err = io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{5, 0} {
		t.Fatal("SOCKS handshake failed", err)
	}
	if _, err = c.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(c, reply[:]); err != nil || reply[0] != 5 || reply[1] == 0 || p.calls.Load() == 0 {
		t.Fatal("SOCKS did not enforce refusal", err)
	}
	if err = s.Stop(); err != nil {
		t.Fatal(err)
	}
}
