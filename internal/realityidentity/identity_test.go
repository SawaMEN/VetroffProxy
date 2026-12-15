package realityidentity

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIdentitySeparation(t *testing.T) {
	for _, pq := range []bool{false, true} {
		s, err := GenerateIdentity(pq)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		c, err := s.Client(s.ShortIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		if (c.MLDSA65Verify != "") != pq {
			t.Fatal("incorrect signature mode")
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), s.PrivateKey) || (pq && strings.Contains(string(raw), s.MLDSA65Seed)) {
			t.Fatal("private key in client identity")
		}
		if _, err := s.Client("invalid"); err == nil {
			t.Fatal("unauthorized short ID accepted")
		}
		c.PublicKey = strings.Repeat("A", 43)
		if c.Validate() == nil {
			t.Fatal("low-order public key accepted")
		}
		s.ShortIDs = append(s.ShortIDs, s.ShortIDs[0])
		if s.Validate() == nil {
			t.Fatal("duplicate short ID accepted")
		}
	}
}

func TestParseShortID(t *testing.T) {
	if _, err := ParseShortID("0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "abcd", "0123456789ABCDEF", "0123456789abcdeg", "0123456789abcdef00"} {
		if _, err := ParseShortID(bad); err == nil {
			t.Fatal("invalid short ID accepted")
		}
	}
}
