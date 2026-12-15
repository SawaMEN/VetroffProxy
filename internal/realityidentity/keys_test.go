package realityidentity

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestKeyPair(t *testing.T) {
	private, public, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	derived, err := PublicKey(private)
	if err != nil || derived != public {
		t.Fatal("public key derivation failed")
	}
	secondPrivate, secondPublic, err := GenerateKeyPair()
	if err != nil || private == secondPrivate || public == secondPublic {
		t.Fatal("independent key generation failed")
	}
	decode := func(s string) []byte {
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatal("invalid key encoding")
		}
		return b
	}
	a, err := ecdh.X25519().NewPrivateKey(decode(private))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ecdh.X25519().NewPublicKey(decode(secondPublic))
	if err != nil {
		t.Fatal(err)
	}
	if secret, err := a.ECDH(b); err != nil || len(secret) != 32 {
		t.Fatal("X25519 key agreement failed")
	}
	for _, invalid := range []string{"", "bad", private + "=", private + "\n", strings.Repeat("A", 43)} {
		if _, err := PublicKey(invalid); err == nil {
			t.Fatal("invalid key accepted")
		}
	}
}

func TestShortID(t *testing.T) {
	id, err := GenerateShortID()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 8 || id != strings.ToLower(id) {
		t.Fatal("invalid short identifier")
	}
}
