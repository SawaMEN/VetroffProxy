package bootstrap

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/profile"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
)

func TestSetupAutoCertificate(t *testing.T) {
	for _, address := range []string{"https://localhost", "https://127.0.0.1", "https://[::1]"} {
		t.Run(address, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "generated")
			o := Options{Server: address, Output: out, AutoCertificate: true}
			if err := Generate(o); err != nil {
				t.Fatal(err)
			}
			c, err := ReadServer(filepath.Join(out, "server.json"))
			if err != nil {
				t.Fatal(err)
			}
			store, err := tlsidentity.NewCertificateStore(c.Certificate, c.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			pair, err := store.Get(nil)
			if err != nil {
				t.Fatal(err)
			}
			link, err := profile.ReadSecretFile(filepath.Join(out, "connection.txt"))
			if err != nil || link.PinSHA256 != tlsidentity.Pin(pair.Leaf) {
				t.Fatal("incorrect generated identity", err)
			}
			before, err := os.ReadFile(c.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			if Generate(o) == nil {
				t.Fatal("existing directory overwritten")
			}
			after, err := os.ReadFile(c.PrivateKey)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("existing private key changed", err)
			}
		})
	}
}

func TestSetupAutoCertificateConflicts(t *testing.T) {
	for _, change := range []func(*Options){
		func(o *Options) { o.Certificate = "cert.pem" },
		func(o *Options) { o.PrivateKey = "key.pem" },
		func(o *Options) { o.CACertFile = "ca.pem" },
		func(o *Options) { o.JoinLinkFile = "connection.txt" },
		func(o *Options) { o.SNI = "other.invalid" },
		func(o *Options) { o.WebRoot = filepath.Dir(o.Output) },
	} {
		o := Options{Server: "https://localhost", Output: filepath.Join(t.TempDir(), "generated"), AutoCertificate: true}
		change(&o)
		if Generate(o) == nil {
			t.Fatal("conflicting automatic certificate setup accepted")
		}
		if _, err := os.Stat(o.Output); !os.IsNotExist(err) {
			t.Fatal("failed setup left output", err)
		}
	}
}
