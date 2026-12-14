package tlsidentity

import (
	"path/filepath"
	"testing"
	"time"
)

func TestActiveCertificateValidityBoundaries(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writePair(t, cert, key, 1, time.Now().Add(time.Hour))
	store, err := NewCertificateStore(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := store.Get(nil)
	if err != nil {
		t.Fatal(err)
	}
	expiry, ok := store.Expiry()
	if !ok || !expiry.Equal(pair.Leaf.NotAfter) {
		t.Fatal("wrong expiration")
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"before validity", pair.Leaf.NotBefore.Add(-time.Nanosecond), false},
		{"start", pair.Leaf.NotBefore, true},
		{"before expiry", expiry.Add(-time.Nanosecond), true},
		{"expiry", expiry, false},
		{"after expiry", expiry.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.getAt(tc.now)
			if (err == nil) != tc.want || (got != nil) != tc.want {
				t.Fatalf("unexpected certificate availability: %v", err)
			}
		})
	}
}
