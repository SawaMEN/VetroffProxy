package bond

import (
	"net/url"
	"testing"
	"time"
)

func TestVATBackoffAndStaleResults(t *testing.T) {
	c := &Client{VAT: true, Endpoints: []*url.URL{{Host: "a.example"}, {Host: "b.example"}}}
	now := time.Unix(1000, 0)
	stale := c.beginVAT(0, now)
	next := c.beginVAT(0, now)
	for i, delay := range []time.Duration{5, 10, 20, 40, 60, 60} {
		c.finishVAT(next, true, false, now)
		if c.beginVAT(1, now).preferH2 {
			t.Fatal("unrelated endpoint affected")
		}
		now = now.Add(delay * time.Second)
		if !c.beginVAT(0, now.Add(-time.Millisecond)).preferH2 {
			t.Fatalf("short cooldown %d", i)
		}
		next = c.beginVAT(0, now)
		if !next.trial || !c.beginVAT(0, now).preferH2 {
			t.Fatalf("expected a single H3 trial %d", i)
		}
	}
	c.finishVAT(next, false, true, now)
	c.finishVAT(stale, true, false, now)
	if c.beginVAT(0, now).preferH2 {
		t.Fatal("late failure replaced current route")
	}
	old := c.beginVAT(0, now)
	c.ResetRouteQuality()
	c.finishVAT(old, true, false, now)
	if c.beginVAT(0, now).preferH2 {
		t.Fatal("old network affected new network")
	}
}

func TestVATEarlyTrialAfterH2Failure(t *testing.T) {
	c := &Client{VAT: true, Endpoints: []*url.URL{{Host: "a.example"}}}
	now := time.Now()
	a := c.beginVAT(0, now)
	a.usedH2 = true
	c.finishVAT(a, true, false, now)
	trial := c.beginVAT(0, now)
	if !trial.trial {
		t.Fatal("H2 failure must permit a new handshake")
	}
	c.finishVAT(trial, false, false, now)
	if !c.beginVAT(0, now).trial {
		t.Fatal("canceled trial left transport blocked")
	}
}
