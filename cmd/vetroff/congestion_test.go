package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
)

func TestCongestionCLI(t *testing.T) {
	var out bytes.Buffer
	var catalog []congestion.Profile
	if printCongestion(&out, true) != nil || json.Unmarshal(out.Bytes(), &catalog) != nil || len(catalog) != 22 {
		t.Fatal("missing profiles")
	}
	path := filepath.Join(t.TempDir(), "link")
	tls := "auto"
	if !neqo.Available {
		tls = "go"
	}
	link, err := profile.Encode(profile.Config{TLSBackend: tls, Version: 1, Servers: []string{"https://example.invalid"}, Username: "sdk", Password: "test-password", Transport: "h3-connect"})
	if err != nil {
		t.Fatal(err)
	}
	if err := profile.WriteSecretFile(path, link); err != nil {
		t.Fatal(err)
	}
	r, err, _ := runConfigReport(t, "--link-file", path, "--quic-congestion", "newreno")
	if err != nil || r.Settings["quic_congestion"] != "newreno" {
		t.Fatalf("missing client CC %v %+v", err, r)
	}
	if _, err, out := runConfigReport(t, "--link-file", path, "--quic-congestion", "sensitive-value"); err == nil || strings.Contains(out, "sensitive-value") {
		t.Fatal("invalid CC accepted or echoed")
	}
	server, file := checkServerFixture(t)
	server.QUICCongestion = "newreno"
	saveCheckServer(t, file, server)
	if _, err, _ := runConfigReport(t, "--config", file); err == nil {
		t.Fatal("QUIC profile accepted without listener")
	}
	server.H3Listen = server.Listen
	saveCheckServer(t, file, server)
	if r, err, _ := runConfigReport(t, "--config", file); err != nil || r.Settings["quic_congestion"] != "newreno" {
		t.Fatal("missing server CC", err)
	}
}

func TestCongestionReportReasons(t *testing.T) {
	f := newDoctorFixture(t, "h3-post", "auto", nil)
	for _, tc := range []struct{ flag, value, reason string }{
		{"--quic-congestion", "brutal:0", "invalid_brutal_rate"},
		{"--quic-congestion", "brutal-fixed:private-input", "invalid_brutal_rate"},
		{"--quic-congestion", "private-input", "unsupported_quic_profile"},
		{"--engine", "necko", "managed_congestion"},
	} {
		args := []string{"--link-file", f.path, "--engine", "auto"}
		if tc.flag == "--engine" {
			args = append(args, "--quic-congestion", "bbr")
		}
		r, err, out := runConfigReport(t, append(args, tc.flag, tc.value)...)
		if err == nil || r.OK || len(r.Checks) == 0 || r.Checks[len(r.Checks)-1].Reason != tc.reason ||
			strings.Contains(out, "private-input") || strings.Contains(out, f.path) || strings.Contains(out, f.config.Password) {
			t.Fatalf("wrong or unredacted diagnostic for %s", tc.reason)
		}
	}
	cfg, file := checkServerFixture(t)
	cfg.H3Listen = cfg.Listen
	cfg.QUICCongestion = "brutal:private-input"
	saveCheckServer(t, file, cfg)
	r, err, out := runConfigReport(t, "--config", file)
	if err == nil || len(r.Checks) != 1 || r.Checks[0].Code != "server_config" ||
		r.Checks[0].Reason != "invalid_brutal_rate" || strings.Contains(out, "private-input") {
		t.Fatal("server error missing or not redacted")
	}
	for cause, want := range map[error]string{
		congestion.ErrNoTCP:       "tcp_transport_required",
		congestion.ErrNoQUIC:      "quic_transport_required",
		congestion.ErrTCP:         "unknown_tcp_profile",
		congestion.ErrUnavailable: "tcp_profile_unavailable",
	} {
		reason, hint := congestionFailure(fmt.Errorf("private-input: %w", cause))
		if reason != want || hint == "" || strings.Contains(hint, "private-input") {
			t.Fatalf("wrong diagnostic for %s", want)
		}
	}
}

func TestDoctorManualQUICAuto(t *testing.T) {
	f := newDoctorFixture(t, "h3-post", "auto", nil)
	target, calls := doctorTCPDestination(t, "echo")
	r, err, out := callDoctor(t, f, target, "--engine", "auto", "--quic-congestion", "brutal:private-rate")
	if err == nil || r.OK || len(r.Checks) != 2 || r.Checks[1].Reason != "invalid_brutal_rate" ||
		strings.Contains(out, "private-rate") || calls.Load() != 0 || f.seen.Load() != 0 {
		t.Fatal("invalid rate must fail before network activity without exposing input")
	}
	want := "quic-go"
	if neqo.Available {
		want = "neqo"
	}
	for _, cc := range []string{"bbr", "brutal:20", "brutal-fixed:12"} {
		cfg, err, _ := runConfigReport(t, "--engine", "auto", "--link-file", f.path, "--ca-cert", f.ca, "--quic-congestion", cc)
		if err != nil || cfg.Settings["quic_backend"] != want || cfg.Settings["quic_congestion"] != cc {
			t.Fatalf("preflight %s: %+v %v", cc, cfg, err)
		}
		r, err, _ := callDoctor(t, f, target, "--engine", "auto", "--quic-congestion", cc)
		if err != nil || !r.OK || r.QUICCongestion != cc || r.QUICBackend != want ||
			r.TCPCongestion != "" || r.Checks[3].HTTPMajor != 3 || r.LastRoute != "h3" {
			t.Fatalf("doctor %s: %+v %v", cc, r, err)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 echoes, got %d", calls.Load())
	}
}
