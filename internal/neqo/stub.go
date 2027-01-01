//go:build !neqo || !cgo || !linux || (!amd64 && (!android || !arm64))

package neqo

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/reality"
)

const Available = false

func NewTransport(Config) (Transport, error) { return nil, ErrUnavailable }

func ServeHTTP3(context.Context, net.PacketConn, *tls.Config, int, string, http.Handler) error {
	return ErrUnavailable
}

func NewRealityTransport(*reality.Client, time.Duration, string, string, DialFunc) (Transport, error) {
	return nil, reality.ErrUnavailable
}
func ServeRealityHTTP3(context.Context, net.PacketConn, *reality.Server, int, string, http.Handler) error {
	return reality.ErrUnavailable
}
