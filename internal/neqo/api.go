// Package neqo adapts the pinned Mozilla HTTP/3 client and server. It is never quic-go.
package neqo

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

const Version = "0.33.0"
const Revision = "1ec4c2a3ccd7ada264112d1b70b070381557d844"

var ErrUnavailable = errors.New("Neqo unavailable: build on Linux amd64 with CGO and -tags nss,neqo after building the pinned Rust bridge")
var ErrCapacity = errors.New("Neqo connection or stream capacity reached")
var errProtocol = errors.New("Neqo TLS/HTTP3 protocol failure")
var errClosed = errors.New("Neqo stream closed")

// StreamResetError carries a peer HTTP/3 application error. Zero also
// represents a local failure or a bridge without reset details.
type StreamResetError uint64

func (e StreamResetError) Error() string { return "Neqo HTTP/3 stream reset" }
func (e StreamResetError) Unwrap() error { return errClosed }

// RetryableReset only applies to Bond operations with duplicate suppression.
// Ordinary HTTP requests must never be replayed after dispatch.
func RetryableReset(err error) bool {
	var code StreamResetError
	if !errors.As(err, &code) {
		return false
	}
	switch code {
	case 0x102, 0x10b, 0x10c, 0x10d: // RFC 9114: internal, rejected, cancelled, incomplete
		return true
	}
	return false
}

type DialFunc = func(context.Context, string, string) (net.Conn, error)

type Config struct {
	Congestion       string // Local QUIC sender profile. Empty preserves the library default.
	DialContext      DialFunc
	TLS              *tls.Config
	HandshakeTimeout time.Duration
	BrowserProfile   string // Measured receive limits only. Neqo retains ownership of QUIC TLS.
}
type Transport interface {
	http.RoundTripper
	Probe(context.Context, *url.URL) error
	CloseIdleConnections()
}

// ReachabilityError is emitted only before HTTP stream creation. TLS trust,
// configuration, malformed replies and HTTP errors are never classified this way.
type ReachabilityError struct{ Err error }

func (e *ReachabilityError) Error() string { return "Neqo handshake unreachable" }
func (e *ReachabilityError) Unwrap() error { return e.Err }

var ErrServerShutdown = errors.New("Neqo HTTP/3 handler shutdown timed out")
