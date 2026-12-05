//go:build linux

package androidtun

import (
	"encoding/json"
	"errors"

	"github.com/SawaMEN/VetroffProxy/internal/profile"
)

// InspectNeckoProfile validates the original versioned connection link using
// the shared canonical parser. Its output contains only fixed policy labels,
// not credentials, endpoints, SNI values, pins or the original input.
// This is a read-only compatibility report, not a connection configuration.
func InspectNeckoProfile(link string) (string, error) {
	cfg, err := profile.Decode(link)
	if err != nil {
		return "", errors.New("invalid connection profile")
	}
	report := neckoProfileReport{
		Schema: 1, ProfileVersion: cfg.Version, BridgeSchema: 1,
		Transport: cfg.Transport, ServerCount: len(cfg.Servers),
		RequiresSNI: cfg.SNI != "", RequiresSPKIPin: cfg.PinSHA256 != "",
		Blockers: neckoProfileBlockers(cfg),
	}
	data, err := json.Marshal(report)
	if err != nil {
		return "", errors.New("profile inspection failed")
	}
	return string(data), nil
}

type neckoProfileReport struct {
	Schema          int      `json:"schema"`
	ProfileVersion  int      `json:"profile_version"`
	BridgeSchema    int      `json:"bridge_schema"`
	Transport       string   `json:"transport"`
	ServerCount     int      `json:"server_count"`
	RequiresSNI     bool     `json:"requires_sni"`
	RequiresSPKIPin bool     `json:"requires_spki_pin"`
	VPNReady        bool     `json:"vpn_ready"`
	Blockers        []string `json:"blockers"`
}

// Schema 1's Android bridge has no explicit TLS 1.3-only policy or native
// identity inputs. Never turn a successfully decoded link into an implicit
// downgrade to the manual diagnostic configuration.
func neckoProfileBlockers(cfg profile.Config) []string {
	blockers := []string{"tls13-policy-unqualified", "android-vpn-unqualified"}
	if cfg.SNI != "" {
		blockers = append(blockers, "sni-not-supported-by-bridge")
	}
	if cfg.PinSHA256 != "" {
		blockers = append(blockers, "spki-pin-not-supported-by-bridge")
	}
	if cfg.Transport != "h2-connect" && cfg.Transport != "h3-connect" {
		blockers = append(blockers, "transport-not-supported")
	}
	if cfg.TLSBackend != "auto" {
		blockers = append(blockers, "explicit-tls-backend-not-supported")
	}
	if len(cfg.Servers) != 1 || cfg.Balance != "failover" || cfg.Bond || cfg.Discover || cfg.Pipeline != "auto" {
		blockers = append(blockers, "cluster-policy-not-supported")
	}
	if cfg.ProtocolPolicy != "" || cfg.ProbeKey != "" {
		blockers = append(blockers, "negotiation-policy-not-supported")
	}
	if cfg.Padding || cfg.AdaptivePadding || cfg.AdaptiveFragmentation || cfg.TrafficShaping || cfg.TimingJitter != "" {
		blockers = append(blockers, "traffic-policy-not-supported")
	}
	if cfg.ConnectTimeout != "15s" || cfg.AttemptTimeout != "5s" {
		blockers = append(blockers, "custom-timeouts-not-supported")
	}
	return blockers
}
