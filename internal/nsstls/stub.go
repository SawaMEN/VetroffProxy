//go:build !nss || !cgo || !linux

package nsstls

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/SawaMEN/VetroffProxy/internal/h2profile"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"net"
	"net/http"
)

type Transport interface {
	http.RoundTripper
	CloseIdleConnections()
}

func NewTransport(*tls.Config) (Transport, error) {
	return nil, errors.New(i18n.Text("NSS backend unavailable: build on Linux with CGO_ENABLED=1 and -tags nss (NSS/NSPR development packages required)"))
}

func DialTLSContext(context.Context, string, string, *tls.Config) (net.Conn, error) {
	return nil, i18n.Error("NSS backend unavailable: build on Linux with CGO_ENABLED=1 and -tags nss (NSS/NSPR development packages required)")
}

func NewTransportWithProfile(config *tls.Config, profile string) (Transport, error) {
	return NewTransportWithProfiles(config, profile, "")
}
func NewTransportWithProfiles(config *tls.Config, profile, clientProfile string) (Transport, error) {
	return NewTransportWithDialer(config, profile, clientProfile, nil)
}
func NewTransportWithDialer(config *tls.Config, profile, clientProfile string, _ func(context.Context, string, string) (net.Conn, error)) (Transport, error) {
	if err := h2profile.Validate(profile); err != nil {
		return nil, err
	}
	if err := ValidateClientProfile(clientProfile); err != nil {
		return nil, err
	}
	return NewTransport(config)
}

func DialTLSContextWithProfile(ctx context.Context, network, addr string, config *tls.Config, profile string) (net.Conn, error) {
	if err := ValidateClientProfile(profile); err != nil {
		return nil, err
	}
	return DialTLSContext(ctx, network, addr, config)
}

// AcceptTLSContext owns and closes raw when NSS is not available. Never fall
// back to Go TLS for a caller that explicitly requests native TLS.
func AcceptTLSContext(_ context.Context, raw net.Conn, _ *tls.Certificate, _ []string) (net.Conn, error) {
	if raw != nil {
		_ = raw.Close()
	}
	return nil, i18n.Error("NSS backend unavailable: build on Linux with CGO_ENABLED=1 and -tags nss (NSS/NSPR development packages required)")
}

func ValidateServerCertificate(*tls.Certificate) error {
	return i18n.Error("NSS backend unavailable: build on Linux with CGO_ENABLED=1 and -tags nss (NSS/NSPR development packages required)")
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

func DialTLSContextWithDialer(ctx context.Context, network, addr string, config *tls.Config, profile string, _ func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	return DialTLSContextWithProfile(ctx, network, addr, config, profile)
}
