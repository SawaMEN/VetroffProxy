//go:build !nss || !cgo || !linux

package nsstls

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/SawaMEN/VetroffProxy/internal/h2profile"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
)

var errUnavailable = i18n.Error("NSS backend unavailable: build on Linux with CGO_ENABLED=1 and -tags nss (NSS/NSPR development packages required)")

// InitForQUIC leaves initialization to nss-rs when TCP TLS is not built.
func InitForQUIC() error { return nil }

func NewTransportWithDialer(_ *tls.Config, profile, clientProfile string, _ func(context.Context, string, string) (net.Conn, error)) (Transport, error) {
	if err := h2profile.Validate(profile); err != nil {
		return nil, err
	}
	if err := ValidateClientProfile(clientProfile); err != nil {
		return nil, err
	}
	return nil, errUnavailable
}

func DialTLSContextWithDialer(_ context.Context, _, _ string, _ *tls.Config, profile string, _ func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if err := ValidateClientProfile(profile); err != nil {
		return nil, err
	}
	return nil, errUnavailable
}

// AcceptTLSContext owns and closes raw when NSS is not available. Never fall
// back to Go TLS for a caller that explicitly requests native TLS.
func AcceptTLSContext(_ context.Context, raw net.Conn, _ *tls.Certificate, _ []string) (net.Conn, error) {
	if raw != nil {
		_ = raw.Close()
	}
	return nil, errUnavailable
}

func ValidateServerCertificate(*tls.Certificate) error {
	return errUnavailable
}

// ServerIdentity exists on non-native builds only to reject registration;
// no substitute token or Go-backed identity is created.
type ServerIdentity struct{}

func RegisterServerIdentity(*tls.Certificate) (*ServerIdentity, error) {
	return nil, i18n.Error("NSS backend unavailable: named server identity requires native NSS")
}
func (*ServerIdentity) Nickname() string { return "" }
func (*ServerIdentity) Close() error     { return nil }

func RealityAvailable() bool { return false }
func NewRealityTransport(*reality.Client, string, string, func(context.Context, string, string) (net.Conn, error)) (Transport, error) {
	return nil, reality.ErrUnavailable
}
func AcceptRealityContext(_ context.Context, raw net.Conn, _ *reality.Server) (net.Conn, error) {
	if raw != nil {
		_ = raw.Close()
	}
	return nil, reality.ErrUnavailable
}

type QUICScope struct{}

func RealityQUICAvailable() bool { return false }
func BeginRealityQUIC(*reality.Client, *reality.Server) (*QUICScope, error) {
	return nil, reality.ErrUnavailable
}
func (*QUICScope) Verified() bool { return false }
func (*QUICScope) Close()         {}
