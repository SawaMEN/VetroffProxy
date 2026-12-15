package realityidentity

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

var ErrSeed = errors.New("invalid encoded post-quantum seed")

func decodeSeed(encoded string, size int) ([]byte, error) {
	if len(encoded) != base64.RawURLEncoding.EncodedLen(size) {
		return nil, ErrSeed
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != size || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return nil, ErrSeed
	}
	return raw, nil
}

// GenerateMLDSA65 returns the FIPS 204 seed and verification key as
// unpadded base64url. The seed must remain on the server.
func GenerateMLDSA65() (seed, verifyKey string, err error) {
	var raw [mldsa65.SeedSize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw[:])
	verify, err := MLDSA65VerifyKey(encoded)
	if err != nil {
		return "", "", err
	}
	return encoded, verify, nil
}

// MLDSA65VerifyKey deterministically derives the verification key from a seed.
func MLDSA65VerifyKey(seed string) (string, error) {
	raw, err := decodeSeed(seed, mldsa65.SeedSize)
	if err != nil {
		return "", err
	}
	var fixed [mldsa65.SeedSize]byte
	copy(fixed[:], raw)
	public, _ := mldsa65.NewKeyFromSeed(&fixed)
	return base64.RawURLEncoding.EncodeToString(public.Bytes()), nil
}

// GenerateMLKEM768 generates independent FIPS 203 key material.
// This is a standalone primitive, not a REALITY TLS key-share implementation.
func GenerateMLKEM768() (seed, encapsulationKey string, err error) {
	private, err := mlkem.GenerateKey768()
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(private.Bytes()),
		base64.RawURLEncoding.EncodeToString(private.EncapsulationKey().Bytes()), nil
}

// MLKEM768EncapsulationKey derives the encapsulation key from a private seed.
func MLKEM768EncapsulationKey(seed string) (string, error) {
	raw, err := decodeSeed(seed, mlkem.SeedSize)
	if err != nil {
		return "", err
	}
	private, err := mlkem.NewDecapsulationKey768(raw)
	if err != nil {
		return "", ErrSeed
	}
	return base64.RawURLEncoding.EncodeToString(private.EncapsulationKey().Bytes()), nil
}
