package androidsdk

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/contract"
	"github.com/SawaMEN/VetroffProxy/internal/enginestatus"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
)

func adaptiveLink(t *testing.T, strict bool) string {
	t.Helper()
	p := profile.Config{
		Version: 1, Servers: []string{"https://example.com"},
		Username: "test", Password: "private-test-password",
		Transport: "h2-connect", TLSBackend: "go",
	}
	if strict {
		p.ProtocolPolicy = contract.ProtocolStrict
	}
	link, err := profile.Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

func TestAdaptiveSessionsPolicyAndLifecycle(t *testing.T) {
	link := adaptiveLink(t, true)
	for _, alternate := range []string{"wss", "h3-post", "h2-connect", ""} {
		if _, err := NewAdaptiveSessions(link, alternate); err == nil {
			t.Fatalf("accepted incompatible carrier %q", alternate)
		}
	}
	if _, err := NewAdaptiveSessions(adaptiveLink(t, false), "h3-connect"); err == nil {
		t.Fatal("accepted non-strict profile")
	}
	a, err := NewAdaptiveSessions(link, "h3-connect")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.NewSession(adaptiveLink(t, false)); err == nil {
		t.Fatal("accepted changed profile")
	}
	s, err := a.NewSession(link)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	if _, err := a.NewSession(link); err == nil {
		t.Fatal("concurrent session accepted")
	}
	if got := s.client.Snapshot().Transport.Transport; got != "h2-connect" {
		t.Fatalf("unexpected cold carrier %q", got)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	s2, err := a.NewSession(link)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Stop()
}

func TestAdaptiveQualityAndTerminalFailure(t *testing.T) {
	now := time.Now()
	a := &AdaptiveSessions{}
	if a.choose(now) != 0 {
		t.Fatal("cold start changed configured carrier")
	}
	a.finish(0, 0, enginestatus.Operations{TCP: enginestatus.OperationStats{
		Succeeded: 3, TotalDurationUS: 300000,
	}}, now)
	if a.choose(now) != 1 {
		t.Fatal("alternate was not selected for an authorized future session")
	}
	a.chosen = 1
	a.finish(1, 0, enginestatus.Operations{TCP: enginestatus.OperationStats{
		Succeeded: 3, TotalDurationUS: 60000,
	}}, now)
	if a.choose(now) != 1 {
		t.Fatal("better observed carrier not retained")
	}
	a.finish(1, 0, enginestatus.Operations{TCP: enginestatus.OperationStats{
		Failed: 3, TotalDurationUS: 300000,
		Failures: enginestatus.Failures{Timeout: 3},
	}}, now)
	if a.choose(now) != 0 {
		t.Fatal("timed-out carrier retained despite better measurements")
	}
	a.NetworkChanged()
	if a.choose(now) != 0 {
		t.Fatal("network change retained old carrier quality")
	}
	a.finish(1, 0, enginestatus.Operations{TCP: enginestatus.OperationStats{
		Succeeded: 3, TotalDurationUS: 60000,
	}}, now)
	if a.quality[1].samples != 0 {
		t.Fatal("old network observations were accepted")
	}
	a.finish(1, 0, enginestatus.Operations{UDPStream: enginestatus.OperationStats{
		Failures: enginestatus.Failures{Trust: 1},
	}}, now)
	a.NetworkChanged()
	if !a.blocked {
		t.Fatal("network change cleared terminal failure")
	}
}

func TestAdaptiveStatusAndExpiredObservations(t *testing.T) {
	link := adaptiveLink(t, true)
	a, err := NewAdaptiveSessions(link, "h3-connect")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.finish(0, 0, enginestatus.Operations{TCP: enginestatus.OperationStats{
		Succeeded: 3, TotalDurationUS: 90000,
	}}, now.Add(-3*time.Minute))
	if a.choose(now) != 0 {
		t.Fatal("expired measurement changed cold-start selection")
	}
	var status struct {
		State        string `json:"state"`
		LastSelected string `json:"last_selected"`
		NetworkEpoch uint64 `json:"network_epoch"`
		Candidates   []struct {
			Fresh   bool   `json:"fresh"`
			Samples uint64 `json:"samples"`
		} `json:"candidates"`
	}
	read := func() {
		t.Helper()
		value := a.StatusJSON()
		if strings.Contains(value, "example.com") || strings.Contains(value, "private-test-password") ||
			strings.Contains(value, link) {
			t.Fatal("adaptive status exposed profile data")
		}
		if err := json.Unmarshal([]byte(value), &status); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if status.State != "idle" || status.LastSelected != "h2-connect" ||
		len(status.Candidates) != 2 || status.Candidates[0].Fresh ||
		status.Candidates[0].Samples != 3 {
		t.Fatalf("unexpected expired quality: %+v", status)
	}
	a.NetworkChanged()
	read()
	if status.NetworkEpoch != 1 || status.Candidates[0].Samples != 0 {
		t.Fatal("network change retained measurements")
	}
	a.finish(0, 1, enginestatus.Operations{TCP: enginestatus.OperationStats{
		Failures: enginestatus.Failures{Protocol: 1},
	}}, now)
	read()
	if status.State != "blocked" {
		t.Fatal("terminal failure missing from diagnostics")
	}
}

func TestAdaptiveSwitchesFromH3FallbackToH2AndIgnoresPeerFailure(t *testing.T) {
	link, err := profile.Encode(profile.Config{
		Version: 1, Servers: []string{"https://example.com"},
		Username: "test", Password: "private-test-password",
		Transport: "h3-connect", H3Fallback: "h2",
		TLSBackend: "go", ProtocolPolicy: contract.ProtocolStrict,
	})
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAdaptiveSessions(link, "h2-connect")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// Destination/peer failure (e.g. HTTP 502) must NOT permanently brick AdaptiveSessions.
	a.finish(0, 0, enginestatus.Operations{TCP: enginestatus.OperationStats{
		Failed:   3,
		Failures: enginestatus.Failures{Peer: 3},
	}}, now)
	if a.blocked {
		t.Fatal("peer failure permanently blocked adaptive sessions")
	}
	// Record 3 samples on primary H3 carrier so choose() explores the H2 alternate.
	a.finish(0, 0, enginestatus.Operations{TCP: enginestatus.OperationStats{
		Succeeded: 3, TotalDurationUS: 300000,
	}}, now)
	// Switching to H2 must clear H3Fallback so vetroff.NewClient succeeds cleanly.
	s, err := a.NewSession(link)
	if err != nil {
		t.Fatalf("switching H3-with-fallback to H2 failed: %v", err)
	}
	defer s.Stop()
	got := s.client.Snapshot().Transport
	if got.Transport != "h2-connect" || got.H3Fallback != "none" {
		t.Fatalf("unexpected switched transport: %+v", got)
	}
}
