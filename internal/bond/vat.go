package bond

import (
	"context"
	"time"
)

// VAT controls only idempotent, sequence-numbered Bond RPCs. The HTTP
// transport itself never replays requests. State is local to one entry point.
type vatPath struct {
	until    time.Time
	delay    time.Duration
	revision uint64
	testing  bool
}

type vatKey struct{}
type vatAttempt struct {
	epoch, revision uint64
	index           int
	preferH2, trial bool
	// Written by the synchronous RoundTrip before returning to the Bond loop.
	usedH2, rejected bool
}

func (c *Client) beginVAT(index int, now time.Time) *vatAttempt {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.vatPaths == nil {
		c.vatPaths = make([]vatPath, len(c.Endpoints))
	}
	p := &c.vatPaths[index]
	a := &vatAttempt{index: index, epoch: c.qualityEpoch, revision: p.revision}
	if p.testing || now.Before(p.until) {
		a.preferH2, a.usedH2 = true, true
	} else if !p.until.IsZero() {
		// Only one real request may test recovery. Other streams keep using H2.
		a.trial, p.testing = true, true
	}
	return a
}

// PreferH2 reports whether this particular Bond record is in recovery.
func PreferH2(ctx context.Context) bool {
	a, _ := ctx.Value(vatKey{}).(*vatAttempt)
	return a != nil && a.preferH2
}

// RetryH3 permits one early handshake if the previous H2 path also failed.
func RetryH3(ctx context.Context) bool {
	a, _ := ctx.Value(vatKey{}).(*vatAttempt)
	return a != nil && a.trial
}

// SelectedH2 distinguishes an unreachable QUIC handshake from an H3 RPC.
func SelectedH2(ctx context.Context) {
	if a, ok := ctx.Value(vatKey{}).(*vatAttempt); ok {
		a.usedH2 = true
	}
}

// RejectedHandshake stops the Bond retry loop on a TLS or protocol rejection.
func RejectedHandshake(ctx context.Context) {
	if a, ok := ctx.Value(vatKey{}).(*vatAttempt); ok {
		a.rejected = true
	}
}

// finishVAT confirms recovery only after a trial record succeeds on H3.
func (c *Client) finishVAT(a *vatAttempt, failed, accepted bool, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.epoch != c.qualityEpoch {
		return false
	}
	p := &c.vatPaths[a.index]
	if a.revision != p.revision {
		return false
	}
	if a.trial {
		p.testing = false
	}
	switch {
	case failed && a.usedH2 && !p.testing:
		// An unavailable H2 path should not leave the session stuck in cooldown.
		p.until = now
	case failed && !a.usedH2:
		if p.delay == 0 {
			p.delay = 5 * time.Second
		} else {
			p.delay = min(2*p.delay, time.Minute)
		}
		p.until = now.Add(p.delay)
	case a.trial && accepted:
		// If a handshake selected H2, its own reachability cache takes over.
		p.until, p.delay = time.Time{}, 0
	default:
		return false
	}
	p.revision++
	return a.trial && accepted && !a.usedH2
}
