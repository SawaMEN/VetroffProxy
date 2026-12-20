package nsstls

import (
	"crypto/tls"
	"net/http"

	"github.com/SawaMEN/VetroffProxy/internal/browserprofile"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
)

// Firefox 162.0.1 and 158 share the measured NSS socket preferences.
const Firefox162 = browserprofile.Firefox162
const Firefox158 = browserprofile.Firefox158

// DefaultProfileNSSVersion is the runtime with implicit TCP preferences.
const DefaultProfileNSSVersion = "3.130"

func ValidateClientProfile(name string) error {
	if name != "" && name != "default" && !browserprofile.IsFirefox(name) {
		return i18n.Error("unknown TLS client profile (choose default, firefox-162 or firefox-158)")
	}
	return nil
}

// SupportsFirefoxProfile lists the exact NSS runtimes tested with the socket
// preferences. Only the original runtime selects them implicitly.
func SupportsFirefoxProfile(version string) bool {
	return version == DefaultProfileNSSVersion || version == "3.135"
}

type Transport interface {
	http.RoundTripper
	CloseIdleConnections()
}

func NewTransport(config *tls.Config) (Transport, error) {
	return NewTransportWithDialer(config, "", "", nil)
}

func NewTransportWithProfiles(config *tls.Config, profile, clientProfile string) (Transport, error) {
	return NewTransportWithDialer(config, profile, clientProfile, nil)
}
