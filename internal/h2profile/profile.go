// Package h2profile configures actual HTTP/2 receive accounting. It does not
// rewrite frames or implement Firefox/Necko or a TLS fingerprint.
package h2profile

import (
	"net/http"

	"github.com/SawaMEN/VetroffProxy/internal/browserprofile"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
)

const Firefox162 = browserprofile.Firefox162
const Firefox158 = browserprofile.Firefox158

// Observed on Firefox 162.0.1 and 158 on Linux. The current
// Go/x/net implementation interprets the connection setting as ADDITIONAL
// credit beyond 65535. Wire tests guard that implementation-specific boundary.
const ConnectionCredit = 12517377
const StreamWindow = 131072
const HeaderTable = 65536

// The Firefox receive profile caps HPACK encoding locally too. This does
// not imply that Firefox request header ordering is reproduced.

func Validate(name string) error {
	if name != "" && name != "default" && !browserprofile.IsFirefox(name) {
		return i18n.Error("unknown HTTP/2 receive profile (choose default, firefox-162 or firefox-158)")
	}
	return nil
}
func Configure(t *http.Transport, name string) error {
	if err := Validate(name); err != nil {
		return err
	}
	if !browserprofile.IsFirefox(name) {
		return nil
	}
	t.HTTP2 = &http.HTTP2Config{
		MaxDecoderHeaderTableSize:     HeaderTable,
		MaxEncoderHeaderTableSize:     HeaderTable,
		MaxReadFrameSize:              16384,
		MaxReceiveBufferPerConnection: ConnectionCredit,
		MaxReceiveBufferPerStream:     StreamWindow,
		StrictMaxConcurrentRequests:   true,
	}
	return nil
}
