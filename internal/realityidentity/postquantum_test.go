package realityidentity

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestMLDSA65Keys(t *testing.T) {
	seed, verify, err := GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	derived, err := MLDSA65VerifyKey(seed)
	if err != nil || derived != verify {
		t.Fatal("verification key derivation failed")
	}
	raw, err := decodeSeed(seed, mldsa65.SeedSize)
	if err != nil {
		t.Fatal(err)
	}
	var fixed [mldsa65.SeedSize]byte
	copy(fixed[:], raw)
	_, private := mldsa65.NewKeyFromSeed(&fixed)
	pubBytes, err := base64.RawURLEncoding.Strict().DecodeString(verify)
	if err != nil || len(pubBytes) != mldsa65.PublicKeySize {
		t.Fatal("invalid verification key")
	}
	var public mldsa65.PublicKey
	if err := public.UnmarshalBinary(pubBytes); err != nil {
		t.Fatal(err)
	}
	message := []byte("local signature test")
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(private, message, nil, false, sig); err != nil {
		t.Fatal(err)
	}
	if !mldsa65.Verify(&public, message, nil, sig) || mldsa65.Verify(&public, []byte("different message"), nil, sig) {
		t.Fatal("signature verification failed")
	}
	for _, bad := range []string{"", seed + "=", seed + "\n", "bad"} {
		if _, err := MLDSA65VerifyKey(bad); err == nil {
			t.Fatal("invalid seed accepted")
		}
	}
}

func TestMLKEM768Keys(t *testing.T) {
	seed, public, err := GenerateMLKEM768()
	if err != nil {
		t.Fatal(err)
	}
	derived, err := MLKEM768EncapsulationKey(seed)
	if err != nil || derived != public {
		t.Fatal("encapsulation key derivation failed")
	}
	raw, err := decodeSeed(seed, mlkem.SeedSize)
	if err != nil {
		t.Fatal(err)
	}
	private, err := mlkem.NewDecapsulationKey768(raw)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, err := base64.RawURLEncoding.Strict().DecodeString(public)
	if err != nil {
		t.Fatal(err)
	}
	encapsulation, err := mlkem.NewEncapsulationKey768(pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	expected, ciphertext := encapsulation.Encapsulate()
	actual, err := private.Decapsulate(ciphertext)
	if err != nil || !bytes.Equal(expected, actual) {
		t.Fatal("key agreement failed")
	}
	if _, err := private.Decapsulate(ciphertext[:len(ciphertext)-1]); err == nil {
		t.Fatal("truncated ciphertext accepted")
	}
	for _, bad := range []string{"", seed + "=", seed + "\n", "bad"} {
		if _, err := MLKEM768EncapsulationKey(bad); err == nil {
			t.Fatal("invalid seed accepted")
		}
	}
}
