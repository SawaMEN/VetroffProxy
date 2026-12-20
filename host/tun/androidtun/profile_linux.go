//go:build linux

package androidtun

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/SawaMEN/VetroffProxy/internal/cluster"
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
	if cfg.Reality != nil || cfg.BrowserProfile != "" {
		blockers = append(blockers, "native-profile-not-supported")
	}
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

// NeckoProfile is a transient, sensitive schema-2 configuration. It is not
// a diagnostic report. Hosts must never persist or log its fields.
type NeckoProfile struct {
	host, username, password, transport, serverName, spkiPin string
	port                                                     int32
}

func (p *NeckoProfile) Host() string       { return p.host }
func (p *NeckoProfile) Port() int32        { return p.port }
func (p *NeckoProfile) Username() string   { return p.username }
func (p *NeckoProfile) Password() string   { return p.password }
func (p *NeckoProfile) Transport() string  { return p.transport }
func (p *NeckoProfile) ServerName() string { return p.serverName }
func (p *NeckoProfile) Pin() string        { return p.spkiPin }

// DecodeNeckoProfile imports only the subset that the experimental schema-2
// listener understands. Every unsupported non-default policy is rejected,
// not silently ignored. This is not a remote trust or VPN qualification.
func DecodeNeckoProfile(link string) (*NeckoProfile, error) {
	cfg, err := profile.Decode(link)
	if err != nil {
		return nil, errors.New("invalid connection profile")
	}
	for _, blocker := range neckoProfileBlockers(cfg) {
		switch blocker {
		case "tls13-policy-unqualified", "android-vpn-unqualified",
			"sni-not-supported-by-bridge", "spki-pin-not-supported-by-bridge":
			// Schema 2 carries these identity inputs. Remote trust remains
			// unqualified and the Android VPN gate is still false.
		default:
			return nil, errors.New("unsupported Necko connection profile")
		}
	}
	origin, err := cluster.Origin(cfg.Servers[0])
	if err != nil {
		return nil, errors.New("invalid connection profile")
	}
	host := strings.ToLower(origin.Hostname())
	if !validNeckoHost(host) || !validNeckoCredential(cfg.Username) || !validNeckoCredential(cfg.Password) {
		return nil, errors.New("unsupported Necko connection profile")
	}
	if cfg.SNI != "" && strings.Trim(cfg.SNI, "0123456789.") == "" {
		return nil, errors.New("unsupported Necko connection profile")
	}
	port := 443
	if origin.Port() != "" {
		port, err = strconv.Atoi(origin.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid connection profile")
		}
	}
	return &NeckoProfile{
		host: host, port: int32(port), username: cfg.Username, password: cfg.Password,
		transport: cfg.Transport, serverName: cfg.SNI, spkiPin: cfg.PinSHA256,
	}, nil
}

func validNeckoHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validNeckoCredential(value string) bool {
	if len(value) < 1 || len(value) > 255 {
		return false
	}
	for _, c := range value {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}
