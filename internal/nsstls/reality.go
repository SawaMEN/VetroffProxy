//go:build nss && cgo && linux

package nsstls

/*
#include "bridge.h"
*/
import "C"

import (
	"context"
	"crypto/tls"
	"net"
	"runtime/cgo"
	"time"
	"unsafe"

	"github.com/SawaMEN/VetroffProxy/internal/reality"
)

func RealityAvailable() bool { return C.ft_reality_available() != 0 }

func NewRealityTransport(cfg *reality.Client, receiveProfile, clientProfile string, dial func(context.Context, string, string) (net.Conn, error)) (Transport, error) {
	if cfg == nil || cfg.Name() == "" {
		return nil, reality.ErrConfig
	}
	if !RealityAvailable() {
		return nil, reality.ErrUnavailable
	}
	return newTransport(&tls.Config{ServerName: cfg.Name(), SessionTicketsDisabled: true, NextProtos: []string{"h2"}}, receiveProfile, clientProfile, dial, cfg)
}

func AcceptRealityContext(ctx context.Context, raw net.Conn, cfg *reality.Server) (net.Conn, error) {
	if cfg == nil || cfg.Name() == "" || !RealityAvailable() {
		if raw != nil {
			_ = raw.Close()
		}
		if cfg == nil || cfg.Name() == "" {
			return nil, reality.ErrConfig
		}
		return nil, reality.ErrUnavailable
	}
	return acceptContext(ctx, raw, nil, []string{"h2"}, cfg)
}

//export ft_go_reality
func ft_go_reality(handle C.uintptr_t, op C.int, in *C.uchar, size C.uint, out *C.uchar, capacity C.uint) C.int {
	c := cgo.Handle(handle).Value().(*conn)
	if c.reality == nil || size > 65536 || capacity > 65536 {
		return 0
	}
	return C.int(c.reality.Step(int(op), unsafe.Slice((*byte)(in), int(size)), unsafe.Slice((*byte)(out), int(capacity))))
}

// WrapRealityStream authenticates an explicitly requested raw stream with no
// ALPN. It is separate from the H2 carrier, which always requires negotiated h2.
func WrapRealityStream(ctx context.Context, raw net.Conn, cfg *reality.Client) (net.Conn, error) {
	if cfg == nil || cfg.Name() == "" || !RealityAvailable() {
		if raw != nil {
			_ = raw.Close()
		}
		if cfg == nil || cfg.Name() == "" {
			return nil, reality.ErrConfig
		}
		return nil, reality.ErrUnavailable
	}
	initOnce.Do(initNSS)
	if initError != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, initError
	}
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return wrapSession(setup, raw, cfg.Name(), &tls.Config{SessionTicketsDisabled: true}, "", nil, "", cfg)
}

func RealityQUICAvailable() bool { return C.ft_reality_quic_available() != 0 }

// QUICScope belongs to a single locked Neqo thread. Close all engines before
// releasing the scope. Only the server replay cache is shared across sockets.
type QUICScope struct {
	client   *reality.Client
	server   *reality.Server
	owner    cgo.Handle
	verified bool
}

type quicProof struct {
	owner     *QUICScope
	handshake *reality.Handshake
}

func BeginRealityQUIC(client *reality.Client, server *reality.Server) (*QUICScope, error) {
	if (client == nil) == (server == nil) {
		return nil, reality.ErrConfig
	}
	q := &QUICScope{client: client, server: server}
	q.owner = cgo.NewHandle(q)
	if C.ft_reality_quic_scope(C.uintptr_t(q.owner)) == 0 {
		q.owner.Delete()
		return nil, reality.ErrUnavailable
	}
	return q, nil
}

func (q *QUICScope) Verified() bool { return q.verified }
func (q *QUICScope) Close() {
	C.ft_reality_quic_scope(0)
	q.owner.Delete()
}

//export ft_go_quic_open
func ft_go_quic_open(owner C.uintptr_t, server C.int, key *C.uchar) C.uintptr_t {
	q := cgo.Handle(owner).Value().(*QUICScope)
	var h *reality.Handshake
	switch {
	case server != 0 && q.server != nil:
		h = q.server.StartQUIC()
	case server == 0 && q.client != nil && key != nil:
		q.verified = false
		pub := q.client.PublicKey()
		copy(unsafe.Slice((*byte)(key), len(pub)), pub[:])
		h = q.client.StartQUIC()
	default:
		return 0
	}
	return C.uintptr_t(cgo.NewHandle(&quicProof{q, h}))
}

//export ft_go_quic_step
func ft_go_quic_step(handle C.uintptr_t, op C.int, in *C.uchar, size C.uint, out *C.uchar, capacity C.uint) C.int {
	id := cgo.Handle(handle)
	p := id.Value().(*quicProof)
	if op == 7 {
		p.handshake.Close()
		id.Delete()
		return 1
	}
	if size > 65536 || capacity > 65536 {
		return 0
	}
	n := p.handshake.Step(int(op), unsafe.Slice((*byte)(in), int(size)), unsafe.Slice((*byte)(out), int(capacity)))
	if p.handshake.Complete() {
		if p.owner.client != nil {
			p.owner.verified = true
		}
		p.handshake.Close()
	}
	return C.int(n)
}
