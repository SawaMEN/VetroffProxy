//go:build mozilla

package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
)

// Mozilla builds bind directly to NSS and Neqo without optional Go backends.
func makeTLStransport(backend string, config *tls.Config, receiveProfile, clientProfile string, dial contextDial) (tlsTransport, error) {
	if backend != "nss" {
		return nil, errors.New("Mozilla build requires NSS")
	}
	return nsstls.NewTransportWithDialer(config, receiveProfile, clientProfile, dial)
}

func makeH3Transport(mode, backend string, config *tls.Config, clientProfile string, quic quicSettings, dial contextDial) (tlsTransport, error) {
	return newNeqoTransport(mode, backend, config, clientProfile, quic, dial)
}

func retryableBondH3(err error) bool { return neqo.RetryableReset(err) }

// ServeHTTP3 uses the same server policy as TCP. The caller owns packetConn.
func (s *Server) ServeHTTP3(ctx context.Context, packetConn net.PacketConn, config *tls.Config, maxConnections int) error {
	return neqo.ServeHTTP3(ctx, packetConn, config, maxConnections, s.QUICCongestion, s)
}
