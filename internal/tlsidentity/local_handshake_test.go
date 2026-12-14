package tlsidentity

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestLocalIdentityTLS13Handshake(t *testing.T) {
	identity, err := GenerateLocalIdentity("localhost")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(identity.CertificatePEM, identity.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateLocalIdentity("localhost")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, host, pin string
		trusted         bool
		want            bool
	}{
		{"valid", "localhost", identity.PinSHA256, true, true},
		{"wrong name", "wrong.invalid", identity.PinSHA256, true, false},
		{"wrong pin", "localhost", other.PinSHA256, true, false},
		{"untrusted", "localhost", identity.PinSHA256, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots := x509.NewCertPool()
			if tc.trusted && !roots.AppendCertsFromPEM(identity.CertificatePEM) {
				t.Fatal("invalid certificate")
			}
			clientConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
			policy, err := Normalize(tc.host, tc.pin)
			if err != nil {
				t.Fatal(err)
			}
			policy.Apply(clientConfig)
			if clientConfig.InsecureSkipVerify {
				t.Fatal("verification disabled")
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			deadline := time.Now().Add(5 * time.Second)
			_ = a.SetDeadline(deadline)
			_ = b.SetDeadline(deadline)
			server := tls.Server(a, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}})
			client := tls.Client(b, clientConfig)
			done := make(chan error, 1)
			go func() { done <- server.Handshake() }()
			err = client.Handshake()
			if (err == nil) != tc.want {
				t.Errorf("client handshake: %v, want success=%v", err, tc.want)
			}
			if err == nil && client.ConnectionState().Version != tls.VersionTLS13 {
				t.Error("unexpected TLS version")
			}
			_ = b.Close()
			if serverErr := <-done; tc.want && serverErr != nil {
				t.Errorf("server handshake: %v", serverErr)
			}
		})
	}
}
