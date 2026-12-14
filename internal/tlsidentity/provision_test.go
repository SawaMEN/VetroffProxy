package tlsidentity

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestProvisionLocalIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	pin, err := ProvisionLocalIdentity(dir, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	store, err := NewCertificateStore(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := store.Get(nil)
	if err != nil || Pin(pair.Leaf) != pin {
		t.Fatal("stored identity mismatch", err)
	}
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProvisionLocalIdentity(dir, "localhost"); err == nil {
		t.Fatal("existing directory accepted")
	}
	after, err := os.ReadFile(key)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing key changed", err)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{dir, cert, key} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0077 != 0 {
				t.Fatal("insecure permissions", path)
			}
		}
	}
	bad := filepath.Join(t.TempDir(), "invalid")
	if _, err := ProvisionLocalIdentity(bad, ""); err == nil {
		t.Fatal("invalid identity accepted")
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("invalid identity left output", err)
	}
}
