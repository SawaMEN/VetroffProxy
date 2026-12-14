package tlsidentity

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestGenerateLocalIdentity(t *testing.T) {
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		t.Run(name, func(t *testing.T) {
			identity, err := GenerateLocalIdentity(name)
			if err != nil {
				t.Fatal(err)
			}
			pair, err := tls.X509KeyPair(identity.CertificatePEM, identity.PrivateKeyPEM)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(identity.CertificatePEM) {
				t.Fatal("invalid trust certificate")
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
				t.Fatal(err)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "wrong.invalid"}); err == nil {
				t.Fatal("wrong name accepted")
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: x509.NewCertPool(), DNSName: name}); err == nil {
				t.Fatal("untrusted certificate accepted")
			}
			if identity.PinSHA256 != Pin(leaf) {
				t.Fatal("pin mismatch")
			}
			other, err := GenerateLocalIdentity(name)
			if err != nil {
				t.Fatal(err)
			}
			if other.PinSHA256 == identity.PinSHA256 {
				t.Fatal("reused key")
			}
		})
	}
	for _, name := range []string{"", "*.invalid", "https://localhost", "a..b"} {
		if _, err := GenerateLocalIdentity(name); err == nil {
			t.Fatalf("invalid name accepted: %q", name)
		}
	}
}
