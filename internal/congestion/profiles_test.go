package congestion

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"
)

func TestCongestionCatalog(t *testing.T) {
	ru := Profiles("ru", []string{"neqo"})
	en := Profiles("en", []string{"quic-go"})
	if len(ru) != 22 || len(ru) != len(en) {
		t.Fatalf("catalog sizes %d %d", len(ru), len(en))
	}
	seen := map[string]bool{}
	for i, p := range ru {
		k := p.Transport + "/" + p.ID
		if seen[k] || p.Name == "" || p.Description == "" || p.Recommendation == "" || p.ID != en[i].ID || p.Description == en[i].Description || p.Recommendation == en[i].Recommendation {
			t.Fatalf("duplicate or incomplete translation for %s", k)
		}
		seen[k] = true
		switch p.Transport {
		case "tcp":
			if (ValidateTCP(p.ID) == nil) != p.Available {
				t.Fatalf("TCP availability %s", k)
			}
		case "quic":
			if p.Available != slices.Contains(p.Backends, "neqo") || en[i].Available != slices.Contains(p.Backends, "quic-go") {
				t.Fatalf("QUIC availability %s", k)
			}
			if p.RequiresMbps {
				p.ID += ":30"
			}
			for _, b := range []string{"neqo", "quic-go"} {
				if (ValidateQUIC(p.ID, b) == nil) != slices.Contains(p.Backends, b) {
					t.Fatalf("%s not valid on %s", k, b)
				}
			}
		default:
			t.Fatalf("bad transport %s", k)
		}
	}
	ru[len(ru)-1].Backends[0] = "changed"
	if ValidateQUIC("prague", "quic-go") != nil {
		t.Fatal("caller mutated the profile registry")
	}
	for _, id := range []string{"bbr\x00reno", "bbrv9", "BRUTAL", "unknown", "reno "} {
		if !errors.Is(ValidateTCP(id), ErrTCP) || !errors.Is(ValidateQUIC(id, "neqo"), ErrQUIC) {
			t.Fatal("bad profile accepted")
		}
	}
	if ValidateQUIC("prague", "neqo") == nil || ValidateQUIC("cubic", "quic-go") == nil {
		t.Fatal("wrong backend accepted")
	}
	if TCPDial(nil, "auto") != nil || ApplyTCP(nil, "auto") != nil || ValidateTCP("") != nil {
		t.Fatal("auto changed default transport")
	}
}

func TestCongestionCustomDialerClosedOnError(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	dial := TCPDial(func(context.Context, string, string) (net.Conn, error) { return a, nil }, "reno")
	if c, err := dial(t.Context(), "tcp", "unused"); c != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("opaque carrier accepted", err)
	}
	if err := a.SetDeadline(time.Now()); err == nil {
		t.Fatal("failed connection left open")
	}
}

func TestCongestionBrutal(t *testing.T) {
	for _, id := range []string{"brutal:1", "brutal:10000", "brutal-fixed:21"} {
		if ValidateQUIC(id, "neqo") != nil || ValidateQUIC(id, "quic-go") != nil {
			t.Fatal(id)
		}
	}
	for _, id := range []string{"brutal", "brutal:", "brutal:0", "brutal:+5", "brutal:001", "brutal:-1", "brutal:25.5", "brutal-fixed:10001", "brutal:2:1", "bbr:20", "auto:1", "newreno:1"} {
		if ValidateQUIC(id, "neqo") == nil {
			t.Fatal(id)
		}
	}
}
