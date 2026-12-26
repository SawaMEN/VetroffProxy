// Package profile defines the versioned vetroff:// connection-link format.
// It never imports local file paths or disables TLS certificate verification.
package profile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SawaMEN/VetroffProxy/internal/authheader"
	"github.com/SawaMEN/VetroffProxy/internal/browserprofile"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/cluster"
	"github.com/SawaMEN/VetroffProxy/internal/contract"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/safejson"
	"github.com/SawaMEN/VetroffProxy/internal/stealth"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
)

const Scheme = "vetroff"
const MaxLinkBytes = 16 << 10

type Config struct {
	Security              string                  `json:"security,omitempty"`
	Reality               *reality.ClientConfig   `json:"reality,omitempty"`
	BrowserProfile        string                  `json:"browser_profile,omitempty"`
	ProtocolPolicy        contract.ProtocolPolicy `json:"protocol_policy,omitempty"`
	XHTTPPath             string                  `json:"xhttp_path,omitempty"`
	XHTTPHost             string                  `json:"xhttp_host,omitempty"`
	Version               int                     `json:"v"`
	Servers               []string                `json:"servers"`
	Username              string                  `json:"username"`
	Password              string                  `json:"password"`
	Transport             string                  `json:"transport,omitempty"`
	TLSBackend            string                  `json:"tls,omitempty"`
	SNI                   string                  `json:"sni,omitempty"`
	PinSHA256             string                  `json:"pin_sha256,omitempty"`
	Encryption            string                  `json:"encryption,omitempty"`
	Balance               string                  `json:"balance,omitempty"`
	BondUDP               bool                    `json:"bond_udp,omitempty"`
	H3Fallback            string                  `json:"h3_fallback,omitempty"`
	Bond                  bool                    `json:"bond,omitempty"`
	Discover              bool                    `json:"discover,omitempty"`
	Pipeline              string                  `json:"pipeline,omitempty"`
	Padding               bool                    `json:"padding,omitempty"`
	AdaptivePadding       bool                    `json:"adaptive_padding,omitempty"`
	ProbeKey              string                  `json:"probe_key,omitempty"`
	AdaptiveFragmentation bool                    `json:"adaptive_fragmentation,omitempty"`
	TrafficShaping        bool                    `json:"traffic_shaping,omitempty"`
	TimingJitter          string                  `json:"timing_jitter,omitempty"`
	ConnectTimeout        string                  `json:"connect_timeout,omitempty"`
	AttemptTimeout        string                  `json:"attempt_timeout,omitempty"`
}

func invalid() error { return errors.New(i18n.Text("invalid vetroff connection link")) }

// normalize validates a complete profile without opening files or sockets.
func (c *Config) normalize() error {
	if c.ProtocolPolicy.Validate() != nil || c.ProtocolPolicy == contract.ProtocolStrict && (c.Bond || c.Discover) {
		return invalid()
	}
	// Direct profiles omit optional negotiation fields.
	if c.ProtocolPolicy == contract.ProtocolDirect {
		c.ProtocolPolicy = ""
	}
	if (c.Version != 1 && c.Version != 2) || len(c.Servers) < 1 || len(c.Servers) > 8 {
		return invalid()
	}
	if !authheader.ValidCredentials(c.Username, c.Password) || !utf8.ValidString(c.Password) {
		return invalid()
	}
	seen := make(map[string]bool)
	for _, raw := range c.Servers {
		u, err := cluster.Origin(raw)
		if err != nil {
			return invalid()
		}
		key := cluster.OriginKey(u)
		if seen[key] {
			return invalid()
		}
		seen[key] = true
	}
	if c.Transport == "" {
		c.Transport = "h2-connect"
	}
	if c.Transport == "vat" {
		if !c.Bond || c.BondUDP || c.Padding || c.AdaptivePadding || c.Reality != nil ||
			(c.H3Fallback != "" && c.H3Fallback != "h2") {
			return invalid()
		}
		// VAT implies H2 recovery. Keep the link readable by the original VAT clients.
		c.H3Fallback = ""
	}
	if c.Transport != "vat" && c.Transport != "h2-connect" && c.Transport != "h2-post" && c.Transport != "wss" && c.Transport != "h3-post" && c.Transport != "h3-connect" && c.Transport != "xhttp-stream-one" && c.Transport != "xhttp-stream-up" && c.Transport != "xhttp-packet-up" {
		return invalid()
	}
	if c.BondUDP && !c.Bond {
		return invalid()
	}
	if c.H3Fallback != "" && c.H3Fallback != "none" && (c.H3Fallback != "h2" || c.Transport != "h3-connect" && c.Transport != "h3-post") {
		return invalid()
	}
	if c.XHTTPPath != "" || c.XHTTPHost != "" {
		settings, err := xhttp.Normalize(c.XHTTPPath, c.XHTTPHost)
		if err != nil || !xhttp.IsMode(c.Transport) {
			return invalid()
		}
		c.XHTTPPath, c.XHTTPHost = settings.Path, settings.Host
	}
	if c.TLSBackend == "" {
		c.TLSBackend = "auto"
	}
	policy, err := tlsidentity.Normalize(c.SNI, c.PinSHA256)
	if err != nil {
		return invalid()
	}
	c.SNI, c.PinSHA256 = policy.SNI, policy.PinSHA256
	if c.Encryption == "" {
		c.Encryption = "tls13"
	}
	if c.Encryption != "tls13" {
		return invalid()
	}
	if c.Version == 1 {
		if c.Security != "" || c.Reality != nil || c.BrowserProfile != "" {
			return invalid()
		}
	} else {
		switch c.Security {
		case "tls":
			if c.Reality != nil {
				return invalid()
			}
		case "reality":
			if c.Reality == nil || c.SNI != "" || c.PinSHA256 != "" || c.Transport == "wss" || c.TLSBackend == "go" {
				return invalid()
			}
			if _, err := c.Reality.Client(); err != nil {
				return invalid()
			}
		default:
			return invalid()
		}
		if c.BrowserProfile != "" {
			if !browserprofile.IsFirefox(c.BrowserProfile) || c.Transport == "wss" || c.TLSBackend == "go" {
				return invalid()
			}
			c.BrowserProfile = browserprofile.Canonical(c.BrowserProfile)
		}
	}
	if buildinfo.MozillaOnly && c.TLSBackend == "go" {
		return invalid()
	}
	if c.Version == 1 && (c.Transport == "h3-post" || c.Transport == "h3-connect" || c.Transport == "vat") && c.TLSBackend == "nss" && (!neqo.Available || !buildinfo.NSSAvailable) {
		return invalid()
	}
	if c.TLSBackend != "auto" && c.TLSBackend != "go" && c.TLSBackend != "nss" {
		return invalid()
	}
	if c.Balance == "" {
		c.Balance = "failover"
	}
	if c.Balance != "failover" && c.Balance != "round-robin" && c.Balance != "least-active" && c.Balance != "adaptive" {
		return invalid()
	}
	if c.Pipeline == "" {
		c.Pipeline = "auto"
	}
	if c.Pipeline != "auto" && c.Pipeline != "4" && c.Pipeline != "8" {
		return invalid()
	}
	if _, err := stealth.ParseTimingJitter(c.TimingJitter, c.AdaptivePadding); err != nil {
		return invalid()
	}
	if stealth.ValidateFragmentation(c.AdaptiveFragmentation, c.AdaptivePadding) != nil {
		return invalid()
	}
	if stealth.ValidateTrafficShaping(c.TrafficShaping, c.AdaptivePadding) != nil {
		return invalid()
	}
	if stealth.ValidateProbeKey(c.ProbeKey, c.ProtocolPolicy == contract.ProtocolStrict) != nil {
		return invalid()
	}
	if c.Discover && (!c.Bond || len(c.Servers) != 1) {
		return invalid()
	}
	if c.Bond && ((!c.Discover && c.Transport != "vat" && len(c.Servers) < 2) || c.Balance == "adaptive") {
		return invalid()
	}
	if c.ConnectTimeout == "" {
		c.ConnectTimeout = "15s"
	}
	if c.AttemptTimeout == "" {
		c.AttemptTimeout = "5s"
	}
	connect, err := time.ParseDuration(c.ConnectTimeout)
	if err != nil || connect <= 0 || connect > 2*time.Minute {
		return invalid()
	}
	attempt, err := time.ParseDuration(c.AttemptTimeout)
	if err != nil || attempt <= 0 || attempt > 30*time.Second || (c.Bond && attempt < 100*time.Millisecond) {
		return invalid()
	}
	return nil
}

// SelectVersion preserves v1 when a v2-only setting is not requested.
func (c *Config) SelectVersion() {
	c.Version, c.Security = 1, ""
	if c.Reality != nil {
		c.Version, c.Security = 2, "reality"
	} else if c.BrowserProfile != "" {
		c.Version, c.Security = 2, "tls"
	}
}

func Encode(config Config) (string, error) {
	if err := config.normalize(); err != nil {
		return "", err
	}
	data, err := json.Marshal(config)
	if err != nil {
		return "", invalid()
	}
	link := Scheme + "://" + base64.RawURLEncoding.EncodeToString(data)
	if len(link) > MaxLinkBytes {
		return "", invalid()
	}
	return link, nil
}

// Decode rejects unknown and duplicate fields. Errors never include the input
// URI, decoded JSON, credentials or parser diagnostics containing those values.
func Decode(link string) (Config, error) {
	var config Config
	if len(link) > MaxLinkBytes || !strings.HasPrefix(link, Scheme+"://") || strings.ContainsAny(link, " \r\n\t") {
		return config, invalid()
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != Scheme || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return config, invalid()
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(u.Host)
	if err != nil || !utf8.Valid(data) {
		return config, invalid()
	}
	// Strict object parsing also checks duplicates inside the identity.
	if safejson.Decode(bytes.NewReader(data), MaxLinkBytes, &config) != nil {
		return Config{}, invalid()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return Config{}, invalid()
	}
	for _, k := range []string{"security", "reality", "browser_profile"} {
		if v, ok := fields[k]; ok && (config.Version != 2 || bytes.Equal(v, []byte("null"))) {
			return Config{}, invalid()
		}
	}
	if config.normalize() != nil {
		return Config{}, invalid()
	}
	return config, nil
}

func Read(reader io.Reader) (Config, error) {
	data, err := io.ReadAll(io.LimitReader(reader, MaxLinkBytes+1))
	if err != nil || len(data) > MaxLinkBytes {
		return Config{}, invalid()
	}
	return Decode(strings.TrimSpace(string(data)))
}
