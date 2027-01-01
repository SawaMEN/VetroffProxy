package main

import (
	"bytes"
	"encoding/json"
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
