package realityidentity

import (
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
