// Package realityidentity manages key material for the planned REALITY
// transport. It does not implement a handshake or establish a connection.
package realityidentity

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

var ErrKey = errors.New("invalid X25519 private key")

// GenerateKeyPair returns a private key and corresponding public key in
// canonical unpadded base64url. Never log or export the private key to clients.
func GenerateKeyPair() (privateKey, publicKey string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// PublicKey derives the public key from a canonical encoded private key.
func PublicKey(privateKey string) (string, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(privateKey)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != privateKey {
		return "", ErrKey
	}
	var nonzero byte
	for _, b := range raw {
		nonzero |= b
	}
	if nonzero == 0 {
		return "", ErrKey
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", ErrKey
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// GenerateShortID returns an independent random eight-byte identifier.
func GenerateShortID() (string, error) {
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}
