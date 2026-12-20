// Package browserprofile identifies measured, local client settings.
// TLS, HTTP/2 and QUIC each apply only the preferences they own.
package browserprofile

const (
	Firefox158     = "firefox-158"
	Firefox162     = "firefox-162"
	Firefox162Full = "firefox-162.0.1"
)

// Canonical accepts the measured patch release and its short profile name.
func Canonical(name string) string {
	if name == Firefox162Full {
		return Firefox162
	}
	return name
}

func IsFirefox(name string) bool {
	switch Canonical(name) {
	case Firefox158, Firefox162:
		return true
	}
	return false
}
