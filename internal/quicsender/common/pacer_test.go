//go:build !mozilla

package common

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

func TestPacerRateAndLongIdle(t *testing.T) {
	var rate congestion.ByteCount = 1_000_000
	p := NewPacer(func() congestion.ByteCount { return rate })
	start := monotime.Now()
	p.SentPacket(start, p.Budget(start))
	if got := p.Budget(start.Add(500 * time.Microsecond)); got != 500 {
		t.Fatal(got)
	}
	if got := p.Budget(start.Add(-time.Millisecond)); got != 0 {
		t.Fatal(got)
	}
	if p.Budget(p.TimeUntilSend()) < p.maxDatagramSize {
		t.Fatal("timer rounded down")
	}
	rate = 1_250_000_000
	burst := NewPacer(p.getBandwidth).Budget(start)
	if got := p.Budget(start.Add(24 * time.Hour)); got != burst {
		t.Fatal("idle refill", got, burst)
	}
	p.SentPacket(start.Add(24*time.Hour), p.maxDatagramSize)
	rate = 125_000
	if got := p.Budget(start.Add(24 * time.Hour)); got != 10*p.maxDatagramSize {
		t.Fatal("stale credit after rate change", got)
	}
	if credit(1_250_000_000, 20*time.Second, 1<<60) != 25_000_000_000 {
		t.Fatal("long interval wrapped")
	}
}

func TestPacerMissingRate(t *testing.T) {
	p := NewPacer(func() congestion.ByteCount { return 0 })
	start := monotime.Now()
	p.SentPacket(start, p.Budget(start))
	if p.TimeUntilSend().Sub(start) <= 0 {
		t.Fatal("missing rate caused immediate spin")
	}
}
