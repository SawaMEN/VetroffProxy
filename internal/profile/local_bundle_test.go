package profile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
)

func TestLocalBundle(t *testing.T) {
	dir := t.TempDir()
	identity, err := tlsidentity.GenerateLocalIdentity("localhost")
	if err != nil {
		t.Fatal(err)
	}
	link, err := Encode(Config{Version: 1, Servers: []string{"https://localhost"}, Username: "local", Password: "secret", SNI: "localhost", PinSHA256: identity.PinSHA256})
	if err != nil {
		t.Fatal(err)
	}
	linkFile, certFile := filepath.Join(dir, "connection.txt"), filepath.Join(dir, "cert.pem")
	if err := WriteSecretFile(linkFile, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, identity.CertificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	gotLink, gotCert, err := LocalBundle(dir)
	if err != nil || gotLink != linkFile || gotCert != certFile {
		t.Fatal("valid bundle rejected", err)
	}
	other, err := tlsidentity.GenerateLocalIdentity("localhost")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, other.CertificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LocalBundle(dir); err == nil {
		t.Fatal("wrong certificate accepted")
	}
	if err := os.WriteFile(certFile, append(identity.CertificatePEM, other.CertificatePEM...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LocalBundle(dir); err == nil {
		t.Fatal("multiple certificates accepted")
	}
}
