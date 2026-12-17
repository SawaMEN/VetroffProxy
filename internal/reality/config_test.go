package reality

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRealityConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file permissions")
	}
	dir := filepath.Join(t.TempDir(), "identity")
	for _, bad := range []string{"", "127.0.0.1", "UPPER.example", "bad name", "target.example/"} {
		if Generate(dir, bad) == nil {
			t.Fatal("invalid DNS name")
		}
	}
	if err := Generate(dir, "test.example"); err != nil {
		t.Fatal(err)
	}
	if Generate(dir, "test.example") == nil {
		t.Fatal("overwrote identity")
	}
	serverFile := filepath.Join(dir, "server.json")
	clientFile := filepath.Join(dir, "client.json")
	s, err := LoadServer(serverFile)
	if err != nil {
		t.Fatal(err)
	}
	c, err := LoadClient(clientFile)
	if err != nil || !bytes.Equal(s.private.PublicKey().Bytes(), c.public[:]) || s.ids[0] != c.shortID || s.Name() != c.Name() {
		t.Fatal("identity mismatch")
	}
	if _, err := LoadClient(serverFile); err == nil {
		t.Fatal("mixed roles")
	}
	if _, err := LoadServer(clientFile); err == nil {
		t.Fatal("mixed roles")
	}
	data, err := os.ReadFile(clientFile)
	if err != nil || bytes.Contains(data, []byte("private")) {
		t.Fatal("client export")
	}
	for _, bad := range []string{
		strings.Replace(string(data), "1,", "2,", 1),
		strings.Replace(string(data), "{", "{\"version\":1,", 1),
		strings.Replace(string(data), "{", "{\"unknown\":true,", 1),
		strings.Replace(string(data), "public_key", "Public_Key", 1),
		string(data) + "{}",
		strings.Repeat(" ", 16384) + string(data),
	} {
		if err := os.WriteFile(clientFile, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadClient(clientFile); err == nil {
			t.Fatal("accepted invalid document")
		}
	}
	link := filepath.Join(dir, "alias")
	if err := os.Symlink(serverFile, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(link); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(serverFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(serverFile); err == nil {
		t.Fatal("public private key")
	}
}
