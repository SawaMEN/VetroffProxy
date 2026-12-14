package tlsidentity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"time"
)

// LocalIdentity contains a self-signed server certificate and its private key.
// Clients must receive the certificate through a trusted provisioning channel
// and retain ordinary TLS hostname and certificate verification.
type LocalIdentity struct {
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	PinSHA256      string
}

// GenerateLocalIdentity creates a TLS identity for an operator-controlled DNS
// name or IP address. Callers must persist it securely rather than regenerate
// it on each restart. No third-party certificate or name is required.
func GenerateLocalIdentity(name string) (LocalIdentity, error) {
	var result LocalIdentity
	template := &x509.Certificate{
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(name); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		policy, err := Normalize(name, "")
		if err != nil || policy.SNI == "" {
			return result, ErrInvalid
		}
		template.DNSNames = []string{policy.SNI}
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return result, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return result, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	template.SerialNumber = serial
	now := time.Now()
	template.NotBefore = now.Add(-5 * time.Minute)
	template.NotAfter = now.AddDate(1, 0, 0)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		return result, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return result, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return result, err
	}
	return LocalIdentity{
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		PrivateKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
		PinSHA256:      Pin(leaf),
	}, nil
}
