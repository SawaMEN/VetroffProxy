package stealth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	ProbeHeader         = "X-Vetroff-Proof"
	ProbeAcceptedHeader = "X-Vetroff-Proof-Accepted"
	ProbeWindow         = 30 * time.Second
	MaxProbeCache       = 4096
	probeDomain         = "VetroffProxy/probe-v1:"
)

var ErrProbeKey = errors.New("probe key requires strict protocol negotiation and 32 random bytes")

// The separate probe key is not a password or a replacement for HTTPS and
// authentication. It is generated once and must be kept out of public covers.
func GenerateProbeKey() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

var strictRawURL = base64.RawURLEncoding.Strict()

func keyBytes(value string) ([32]byte, bool) {
	var out [32]byte
	if len(value) != 43 {
		return out, false
	}
	n, err := strictRawURL.Decode(out[:], []byte(value))
	return out, err == nil && n == 32
}

func ValidateProbeKey(value string, strict bool) error {
	if value == "" {
		return nil
	}
	if _, ok := keyBytes(value); !ok || !strict {
		return ErrProbeKey
	}
	return nil
}

func proofMAC(key []byte, stamp, nonce string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(probeDomain))
	mac.Write([]byte(stamp))
	mac.Write([]byte{'.'})
	mac.Write([]byte(nonce))
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	return sum
}

// A fresh nonce and wall-clock timestamp produce one bounded authenticated
// proof for an already-TLS-protected proxy request. No alternative transport
// or response downgrade is attempted on failure.
func NewProbeProof(key string) (string, error) {
	b, ok := keyBytes(key)
	if !ok {
		return "", ErrProbeKey
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	token := base64.RawURLEncoding.EncodeToString(nonce[:])
	sum := proofMAC(b[:], stamp, token)
	signature := base64.RawURLEncoding.EncodeToString(sum[:])
	return stamp + "." + token + "." + signature, nil
}

// ProbeConfirmation authenticates server acceptance of one precise request.
func ProbeConfirmation(key, proof string) (string, error) {
	b, ok := keyBytes(key)
	if !ok {
		return "", ErrProbeKey
	}
	mac := hmac.New(sha256.New, b[:])
	mac.Write([]byte("VetroffProxy/probe-accepted-v1:"))
	mac.Write([]byte(proof))
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func VerifyProbeConfirmation(key, proof, received string) bool {
	if len(received) != 43 {
		return false
	}
	expected, err := ProbeConfirmation(key, proof)
	return err == nil && hmac.Equal([]byte(expected), []byte(received))
}

func VerifyProbeProof(key, proof string, now time.Time) (int64, bool) {
	b, ok := keyBytes(key)
	if !ok || len(proof) > 90 || len(proof) < 65 {
		return 0, false
	}
	stampStr, rest, ok := strings.Cut(proof, ".")
	if !ok {
		return 0, false
	}
	nonceStr, sigStr, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(sigStr, ".") || len(nonceStr) != 16 || len(sigStr) != 43 {
		return 0, false
	}
	stamp, err := strconv.ParseInt(stampStr, 10, 64)
	if err != nil || strconv.FormatInt(stamp, 10) != stampStr ||
		stamp < now.Unix()-int64(ProbeWindow/time.Second) ||
		stamp > now.Unix()+int64(ProbeWindow/time.Second) {
		return 0, false
	}
	var nonce [12]byte
	if n, err := strictRawURL.Decode(nonce[:], []byte(nonceStr)); err != nil || n != 12 {
		return 0, false
	}
	var sig [sha256.Size]byte
	if n, err := strictRawURL.Decode(sig[:], []byte(sigStr)); err != nil || n != sha256.Size {
		return 0, false
	}
	expected := proofMAC(b[:], stampStr, nonceStr)
	if !hmac.Equal(sig[:], expected[:]) {
		return 0, false
	}
	return stamp, true
}
