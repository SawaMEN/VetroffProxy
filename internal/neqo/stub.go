//go:build !neqo || !cgo || !linux || !amd64

package neqo

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
)

const Available = false

func NewTransport(Config) (Transport, error) { return nil, ErrUnavailable }

func ServeHTTP3(context.Context, net.PacketConn, *tls.Config, int, http.Handler) error {
	return ErrUnavailable
}
