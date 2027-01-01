package androidsdk

import (
	"encoding/json"
	"errors"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
)

// ModuleSchema versions the standalone Android module API independently of
// the Go SDK, package release and wire protocol.
const ModuleSchema = 1

var errModuleCompatibility = errors.New("incompatible Vetroff module contract")

// moduleInfo is additive metadata, not proof of artifact authenticity or
// evidence that a remote server supports the advertised protocol.
type moduleInfo struct {
	ModuleSchema int               `json:"module_schema"`
	SDKSchema    int               `json:"sdk_schema"`
	WireVersions []string          `json:"wire_versions"`
	Runtime      vetroff.BuildInfo `json:"runtime"`
}

func currentModuleInfo() moduleInfo {
	return moduleInfo{
		ModuleSchema: ModuleSchema,
		SDKSchema:    vetroff.SDKSchema,
		WireVersions: []string{vetroff.ProtocolDraft},
		Runtime:      vetroff.RuntimeInfo(),
	}
}

// ModuleInfoJSON identifies this loaded module without creating a session,
// opening a socket or consuming credentials.
func ModuleInfoJSON() string {
	data, err := json.Marshal(currentModuleInfo())
	if err != nil {
		return "{}"
	}
	return string(data)
}

// CheckCompatibility checks the host's explicit module, SDK and wire
// expectations. Unknown versions fail closed; no automatic downgrade occurs.
// This is a local check and must not replace peer negotiation or verification
// of the downloaded artifact before loading native code.
func CheckCompatibility(moduleSchema, sdkSchema int, wireVersion string) error {
	if moduleSchema != ModuleSchema || sdkSchema != vetroff.SDKSchema ||
		wireVersion != vetroff.ProtocolDraft {
		return errModuleCompatibility
	}
	return nil
}

// NewCompatibleSession validates the local API contract before parsing the
// confidential connection link. Existing NewSession callers remain supported.
func NewCompatibleSession(link string, moduleSchema, sdkSchema int, wireVersion string) (*Session, error) {
	if err := CheckCompatibility(moduleSchema, sdkSchema, wireVersion); err != nil {
		return nil, err
	}
	return NewSession(link)
}

// NewCompatibleSessionWithLimit gives an embedding application explicit
// control of the combined TCP/UDP/pending connection limit, without changing
// the profile's transport, authentication or wire negotiation policy.
func NewCompatibleSessionWithLimit(link string, moduleSchema, sdkSchema int, wireVersion string, maxConnections int) (*Session, error) {
	return newLimitedSession(link, moduleSchema, sdkSchema, wireVersion, maxConnections, false, 0)
}

// NewCompatibleSessionWithH2Fallback opts a Go H3 profile into pre-request
// H2 fallback on the same origin. A zero handshake budget uses two seconds.
func NewCompatibleSessionWithH2Fallback(link string, moduleSchema, sdkSchema int, wireVersion string, maxConnections, timeoutMillis int) (*Session, error) {
	return newLimitedSession(link, moduleSchema, sdkSchema, wireVersion, maxConnections, true, timeoutMillis)
}

func newLimitedSession(link string, moduleSchema, sdkSchema int, wireVersion string, maxConnections int, fallback bool, timeoutMillis int) (*Session, error) {
	if err := CheckCompatibility(moduleSchema, sdkSchema, wireVersion); err != nil {
		return nil, err
	}
	if timeoutMillis != 0 && (timeoutMillis < 100 || timeoutMillis > 10000) {
		return nil, errors.New("QUIC handshake timeout must be 0 or 100 through 10000 milliseconds")
	}
	if maxConnections < 1 || maxConnections > 4096 {
		return nil, errors.New("module connection limit must be 1 through 4096")
	}
	cfg, err := vetroff.ClientConfigFromLink(link)
	if err != nil {
		return nil, err
	}
	if fallback {
		if (cfg.Transport != "h3-connect" && cfg.Transport != "h3-post") ||
			cfg.TLSBackend != "go" || cfg.Reality != nil || cfg.BrowserProfile != "" {
			return nil, errors.New("H2 fallback requires a Go H3 profile")
		}
		cfg.H3Fallback = "h2"
		cfg.QUICHandshakeTimeout = time.Duration(timeoutMillis) * time.Millisecond
	}
	cfg.MaxConnections = maxConnections
	client, err := vetroff.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Session{client: client}, nil
}
