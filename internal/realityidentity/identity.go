package realityidentity

import (
	"crypto/ecdh"
	"encoding/hex"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

var ErrIdentity = errors.New("invalid REALITY identity")

// ServerIdentity is private configuration. Never include it in a client
// profile, diagnostic output or public configuration.
type ServerIdentity struct {
	PrivateKey  string   `json:"private_key"`
	ShortIDs    []string `json:"short_ids"`
	MLDSA65Seed string   `json:"mldsa65_seed,omitempty"`
}

// ClientIdentity contains only the material needed by a single client.
// The short ID should still be treated as confidential connection metadata.
type ClientIdentity struct {
	PublicKey     string `json:"public_key"`
	ShortID       string `json:"short_id"`
	MLDSA65Verify string `json:"mldsa65_verify,omitempty"`
}

const MaxShortIDs = 256

// ParseShortID requires the full eight-byte canonical encoding used by
// VetroffProxy generators. Shorter identifiers from other implementations
// must be explicitly normalized by the importing application.
func ParseShortID(s string) ([8]byte, error) {
	var id [8]byte
	if len(s) != hex.EncodedLen(len(id)) {
		return id, ErrIdentity
	}
	n, err := hex.Decode(id[:], []byte(s))
	if err != nil || n != len(id) || hex.EncodeToString(id[:]) != s {
		return [8]byte{}, ErrIdentity
	}
	return id, nil
}

func (s ServerIdentity) Validate() error {
	if _, err := PublicKey(s.PrivateKey); err != nil {
		return ErrIdentity
	}
	if len(s.ShortIDs) == 0 || len(s.ShortIDs) > MaxShortIDs {
		return ErrIdentity
	}
	seen := make(map[[8]byte]bool, len(s.ShortIDs))
	for _, encoded := range s.ShortIDs {
		id, err := ParseShortID(encoded)
		if err != nil || seen[id] {
			return ErrIdentity
		}
		seen[id] = true
	}
	if s.MLDSA65Seed != "" {
		if _, err := MLDSA65VerifyKey(s.MLDSA65Seed); err != nil {
			return ErrIdentity
		}
	}
	return nil
}

// Validate checks a public identity without opening files or sockets.
func (c ClientIdentity) Validate() error {
	raw, err := decodeSeed(c.PublicKey, 32)
	if err != nil {
		return ErrIdentity
	}
	public, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return ErrIdentity
	}
	// Detect low-order public keys using a fixed validation-only scalar.
	// This scalar is never used for session key agreement.
	var scalar [32]byte
	scalar[0] = 9
	private, err := ecdh.X25519().NewPrivateKey(scalar[:])
	if err != nil {
		return ErrIdentity
	}
	if _, err := private.ECDH(public); err != nil {
		return ErrIdentity
	}
	if _, err := ParseShortID(c.ShortID); err != nil {
		return ErrIdentity
	}
	if c.MLDSA65Verify != "" {
		raw, err := decodeSeed(c.MLDSA65Verify, mldsa65.PublicKeySize)
		if err != nil {
			return ErrIdentity
		}
		var verify mldsa65.PublicKey
		if err := verify.UnmarshalBinary(raw); err != nil {
			return ErrIdentity
		}
	}
	return nil
}

// Client derives a client identity for an explicitly authorized short ID.
// Private server fields are never copied to the returned structure.
func (s ServerIdentity) Client(shortID string) (ClientIdentity, error) {
	if err := s.Validate(); err != nil {
		return ClientIdentity{}, err
	}
	allowed := false
	for _, id := range s.ShortIDs {
		if id == shortID {
			allowed = true
		}
	}
	if !allowed {
		return ClientIdentity{}, ErrIdentity
	}
	public, err := PublicKey(s.PrivateKey)
	if err != nil {
		return ClientIdentity{}, ErrIdentity
	}
	c := ClientIdentity{PublicKey: public, ShortID: shortID}
	if s.MLDSA65Seed != "" {
		c.MLDSA65Verify, err = MLDSA65VerifyKey(s.MLDSA65Seed)
		if err != nil {
			return ClientIdentity{}, ErrIdentity
		}
	}
	if err := c.Validate(); err != nil {
		return ClientIdentity{}, err
	}
	return c, nil
}

// GenerateIdentity creates an independent server identity with one short ID.
// ML-KEM key shares are session-specific and are not part of this structure.
func GenerateIdentity(postQuantumSignature bool) (ServerIdentity, error) {
	private, _, err := GenerateKeyPair()
	if err != nil {
		return ServerIdentity{}, err
	}
	id, err := GenerateShortID()
	if err != nil {
		return ServerIdentity{}, err
	}
	s := ServerIdentity{PrivateKey: private, ShortIDs: []string{id}}
	if postQuantumSignature {
		s.MLDSA65Seed, _, err = GenerateMLDSA65()
		if err != nil {
			return ServerIdentity{}, err
		}
	}
	return s, nil
}
