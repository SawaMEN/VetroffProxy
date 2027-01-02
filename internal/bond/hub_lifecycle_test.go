package bond

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

func TestHubIdleRecheckAndOwnerAccounting(t *testing.T) {
	type ownerKey struct{}
	owner := func(ctx context.Context) string { return ctx.Value(ownerKey{}).(string) }
	dial, calls := echoDial(t)
	h := &Hub{MaxSessions: 2, Dial: dial, Owner: owner}
	defer h.Close()
	a := context.WithValue(t.Context(), ownerKey{}, "a")
	b := context.WithValue(t.Context(), ownerKey{}, "b")
	key := freshToken(21)
	first, err := h.get(a, key, "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	other, err := h.get(b, key, "example.org:443")
	if err != nil || other == first || calls.Load() != 2 {
		t.Fatal("owner isolation", err)
	}
	if _, err := h.get(a, freshToken(22), "example.org:443"); err == nil {
		t.Fatal("over capacity")
	}
	// Simulate an already-dispatched timer running after a fresh record.
	first.expire()
	if first.closed.Load() {
		t.Fatal("stale timer closed a live session")
	}
	first.mu.Lock()
	first.lastActivity = time.Now().Add(-lifetime)
	first.mu.Unlock()
	first.expire()
	if !first.closed.Load() || other.closed.Load() {
		t.Fatal("incorrect idle expiration")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { first.stop(net.ErrClosed) })
	}
	wg.Wait()
	h.mu.Lock()
	if h.active != 1 || h.tombstones["a"] != 1 {
		t.Error("double release")
	}
	h.sweepLocked(time.Now().Add(time.Minute))
	if h.active != 1 || len(h.sessions) != 1 || len(h.tombstones) != 0 {
		t.Error("stale owner count")
	}
	h.mu.Unlock()
}

func TestHubShutdownCancelsPendingDial(t *testing.T) {
	started := make(chan struct{})
	h := &Hub{Dial: func(ctx context.Context, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = h.get(t.Context(), freshToken(23), "example.org:443") }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("dial not started")
	}
	_ = h.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pending dial not cancelled")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active != 0 {
		t.Fatal("pending slot leaked")
	}
}
