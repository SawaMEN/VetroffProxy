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

func NewRealityTransport(cfg *reality.Client, receiveProfile string, dial func(context.Context, string, string) (net.Conn, error)) (Transport, error) {
	if cfg == nil || cfg.Name() == "" {
		return nil, reality.ErrConfig
	}
	if !RealityAvailable() {
		return nil, reality.ErrUnavailable
	}
	return newTransport(&tls.Config{ServerName: cfg.Name(), SessionTicketsDisabled: true, NextProtos: []string{"h2"}}, receiveProfile, "", dial, cfg)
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
