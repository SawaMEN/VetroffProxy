package androidsdk

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
)

func TestModuleInfoJSON(t *testing.T) {
	var info moduleInfo
	raw := ModuleInfoJSON()
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		t.Fatal(err)
	}
	if info.ModuleSchema != ModuleSchema || info.SDKSchema != vetroff.SDKSchema ||
		len(info.WireVersions) != 1 || info.WireVersions[0] != vetroff.ProtocolDraft {
		t.Fatalf("unexpected module metadata: %+v", info)
	}
	if info.Runtime.ProtocolDraft != vetroff.ProtocolDraft || info.Runtime.Product != "protocol-core" {
		t.Fatal("inconsistent runtime metadata")
	}
	if strings.Contains(raw, "vetroff://") {
		t.Fatal("module metadata contains a connection link")
	}
}

func TestCheckCompatibility(t *testing.T) {
	tests := []struct {
		name        string
		module, sdk int
		wire        string
		ok          bool
	}{
		{"current", ModuleSchema, vetroff.SDKSchema, vetroff.ProtocolDraft, true},
		{"future module", ModuleSchema + 1, vetroff.SDKSchema, vetroff.ProtocolDraft, false},
		{"missing module", 0, vetroff.SDKSchema, vetroff.ProtocolDraft, false},
		{"future SDK", ModuleSchema, vetroff.SDKSchema + 1, vetroff.ProtocolDraft, false},
		{"missing SDK", ModuleSchema, 0, vetroff.ProtocolDraft, false},
		{"future wire", ModuleSchema, vetroff.SDKSchema, "vetroff-draft-999", false},
		{"empty wire", ModuleSchema, vetroff.SDKSchema, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckCompatibility(tt.module, tt.sdk, tt.wire)
			if tt.ok && err != nil || !tt.ok && !errors.Is(err, errModuleCompatibility) {
				t.Fatalf("unexpected compatibility result: %v", err)
			}
		})
	}
}

func TestCompatibleSessionRejectsBeforeProfileParsing(t *testing.T) {
	const secret = "vetroff://private-invalid-link"
	s, err := NewCompatibleSession(secret, 0, vetroff.SDKSchema, vetroff.ProtocolDraft)
	if s != nil || !errors.Is(err, errModuleCompatibility) || strings.Contains(err.Error(), secret) {
		t.Fatalf("unexpected incompatible session result: %v", err)
	}
	s, err = NewCompatibleSession(secret, ModuleSchema, vetroff.SDKSchema, vetroff.ProtocolDraft)
	if s != nil || err == nil || errors.Is(err, errModuleCompatibility) {
		t.Fatal("compatible session did not proceed to profile validation")
	}
}

func TestCompatibleSessionLifecycle(t *testing.T) {
	link, err := profile.Encode(profile.Config{
		Version: 1, Servers: []string{"https://example.com"},
		Username: "test", Password: "private-test-password",
		Transport: "h2-connect", TLSBackend: "go",
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewCompatibleSession(link, ModuleSchema, vetroff.SDKSchema, vetroff.ProtocolDraft)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	port, err := s.StartSOCKS()
	if err != nil || port <= 0 {
		t.Fatalf("local listener failed: %v", err)
	}
	if _, err := s.StartSOCKS(); err == nil {
		t.Fatal("duplicate local listener accepted")
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartSOCKS(); err == nil {
		t.Fatal("closed session restarted")
	}
}
