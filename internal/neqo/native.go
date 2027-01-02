//go:build neqo && cgo && linux && (amd64 || (android && arm64))

package neqo

/*
#cgo android LDFLAGS: -L${SRCDIR}/../../rust/neqo-bridge/target/android -lvetroff_neqo -lssl3 -lsmime3 -lnss3 -lnssutil3 -lplds4 -lplc4 -lnspr4 -ldl -lm -llog
#cgo !android LDFLAGS: -L${SRCDIR}/../../rust/neqo-bridge/target/cgo -lvetroff_neqo -lssl3 -lsmime3 -lnss3 -lnssutil3 -lplds4 -lplc4 -lnspr4 -ldl -lm -lpthread
#include "bridge.h"
#include "build_stamp.h"
*/
import "C"

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"unsafe"

	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
)

const Available = true

var errBridge = errors.New("Neqo bridge rejected operation")

// Only the owning actor accesses an engine, on one locked OS thread. Reuse
// scalar out-parameters: fresh locals escape through cgo on every poll/read.
// The bridge borrows them synchronously and never retains these Go pointers.
// Keep this object free of pointers to other Go objects.
type engine struct {
	p                     unsafe.Pointer
	value                 C.uint64_t
	eventStream, eventArg C.uint64_t
	eventKind, finValue   C.uint32_t
}

func ptr(p []byte) *C.uint8_t {
	if len(p) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&p[0]))
}
func initBridge() error {
	if err := nsstls.InitForQUIC(); err != nil {
		return err
	}
	return checkABI()
}
func checkABI() error {
	if C.ftn_abi() != 2 || C.ftn_init() != 0 {
		return errors.New("Neqo ABI or pinned NSS 3.130 runtime mismatch")
	}
	return nil
}

// ProbeServerIdentity verifies registration with the pinned nss-rs server
// constructor. The caller retains the NSS token for the whole call.
func ProbeServerIdentity(nickname string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := initBridge(); err != nil {
		return err
	}
	name := []byte(nickname)
	if C.ftn_probe_server_identity(ptr(name), C.size_t(len(name))) < 0 {
		return errors.New("Neqo server rejected NSS certificate identity")
	}
	return nil
}

func newEngine(settings []byte) (*engine, error) {
	if err := initBridge(); err != nil {
		return nil, err
	}
	p := C.ftn_new(ptr(settings), C.size_t(len(settings)))
	if p == nil {
		return nil, errBridge
	}
	return &engine{p: p}, nil
}
func (e *engine) shutdown() { C.ftn_shutdown(e.p) }
func (e *engine) close()    { C.ftn_free(e.p); e.p = nil }
func (e *engine) input(p []byte) error {
	if C.ftn_input(e.p, ptr(p), C.size_t(len(p))) < 0 {
		return errProtocol
	}
	return nil
}
func (e *engine) output(p []byte) (int, uint64, error) {
	e.value = 0
	n := int(C.ftn_output(e.p, ptr(p), C.size_t(len(p)), &e.value))
	if n < 0 {
		return 0, 0, errProtocol
	}
	return n, uint64(e.value), nil
}
func (e *engine) event(buf []byte) (uint32, uint64, uint64, int, error) {
	e.eventKind, e.eventStream, e.eventArg = 0, 0, 0
	n := int(C.ftn_event(e.p, &e.eventKind, &e.eventStream, &e.eventArg, ptr(buf), C.size_t(len(buf))))
	if n < 0 {
		return 0, 0, 0, 0, errProtocol
	}
	return uint32(e.eventKind), uint64(e.eventStream), uint64(e.eventArg), n, nil
}
func (e *engine) authenticate() error {
	if C.ftn_auth(e.p) < 0 {
		return errProtocol
	}
	return nil
}
func (e *engine) resume(token []byte) error {
	if C.ftn_resume(e.p, ptr(token), C.size_t(len(token))) < 0 {
		return errProtocol
	}
	return nil
}
func (e *engine) reverified() error {
	if C.ftn_reverified(e.p) < 0 {
		return errProtocol
	}
	return nil
}
func (e *engine) fetch(metadata []byte) (uint64, error) {
	e.value = 0
	if C.ftn_fetch(e.p, ptr(metadata), C.size_t(len(metadata)), &e.value) < 0 {
		return 0, errProtocol
	}
	return uint64(e.value), nil
}
func (e *engine) send(id uint64, p []byte) (int, error) {
	n := int(C.ftn_send(e.p, C.uint64_t(id), ptr(p), C.size_t(len(p))))
	if n < 0 {
		return 0, errProtocol
	}
	return n, nil
}
func (e *engine) fin(id uint64) error {
	if C.ftn_fin(e.p, C.uint64_t(id)) < 0 {
		return errProtocol
	}
	return nil
}
func (e *engine) read(id uint64, p []byte) (int, bool, error) {
	e.finValue = 0
	n := int(C.ftn_read(e.p, C.uint64_t(id), ptr(p), C.size_t(len(p)), &e.finValue))
	if n < 0 {
		return 0, false, errProtocol
	}
	return n, e.finValue != 0, nil
}
func (e *engine) reset(id uint64) { C.ftn_reset(e.p, C.uint64_t(id)) }

// serverEngine is the native QUIC/H3 server protocol core. Its
// caller owns the UDP socket, certificate token, HTTP authorization, admission,
// request lifetimes and all operations on one locked OS thread.
type serverEngine struct {
	p                     unsafe.Pointer
	wait                  C.uint64_t
	remoteLen             C.size_t
	remote                [256]byte
	eventStream, eventArg C.uint64_t
	eventKind             C.uint32_t
}

const realityMode = "reality-quic-v1"

func newServerEngine(nickname, local string, limit int) (*serverEngine, error) {
	return startServerEngine(nickname, local, limit, false, "")
}

func startServerEngine(nickname, local string, limit int, reality bool, cc string) (*serverEngine, error) {
	if limit < 1 || limit > 512 {
		return nil, errors.New("invalid Neqo server limit")
	}
	if err := initBridge(); err != nil {
		return nil, err
	}
	settings := putFields(nickname, local)
	if cc != "" {
		settings = append(settings, putFields("cc-v1", cc)...)
	}
	if reality {
		settings = append(settings, putFields(realityMode)...)
	}
	p := C.ftn_server_new(ptr(settings), C.size_t(len(settings)), C.size_t(limit))
	if p == nil {
		return nil, errBridge
	}
	return &serverEngine{p: p}, nil
}

func (e *serverEngine) close() {
	C.ftn_server_free(e.p)
	e.p = nil
}

func (e *serverEngine) input(remote, local netip.AddrPort, packet []byte) error {
	// Input and output are synchronous calls serialized by the actor.
	addr := encodePacketAddresses(e.remote[:0], remote, local)
	if C.ftn_server_input(e.p, ptr(addr), C.size_t(len(addr)), ptr(packet), C.size_t(len(packet))) < 0 {
		return errProtocol
	}
	return nil
}

func (e *serverEngine) output(packet []byte) (int, netip.AddrPort, netip.AddrPort, uint64, error) {
	e.remoteLen, e.wait = 0, 0
	n := int(C.ftn_server_output(e.p, ptr(packet), C.size_t(len(packet)),
		ptr(e.remote[:]), C.size_t(len(e.remote)), &e.remoteLen, &e.wait))
	var remote, local netip.AddrPort
	if n < 0 || n > len(packet) || e.remoteLen > C.size_t(len(e.remote)) {
		return 0, remote, local, 0, errProtocol
	}
	if n != 0 {
		fields, err := takeFields(e.remote[:int(e.remoteLen)])
		if err != nil || len(fields) != 2 {
			return 0, remote, local, 0, errProtocol
		}
		remote, err = netip.ParseAddrPort(string(fields[0]))
		if err != nil {
			return 0, remote, local, 0, errProtocol
		}
		local, err = netip.ParseAddrPort(string(fields[1]))
		if err != nil {
			return 0, remote, local, 0, errProtocol
		}
	}
	return n, remote, local, uint64(e.wait), nil
}

// request is called synchronously on the headers event, before the next poll.
func (e *serverEngine) request(buf []byte) (netip.AddrPort, tls.ConnectionState, []byte, error) {
	var state tls.ConnectionState
	if len(buf) < 4 || uint64(binary.BigEndian.Uint32(buf)) > uint64(len(buf)-4) {
		return netip.AddrPort{}, state, nil, errProtocol
	}
	end := 4 + int(binary.BigEndian.Uint32(buf))
	peer, err := netip.ParseAddrPort(string(buf[4:end]))
	if err != nil {
		return netip.AddrPort{}, state, nil, errProtocol
	}
	// The bridge validates the TLS version and ALPN before admitting streams.
	state.HandshakeComplete = true
	state.Version = tls.VersionTLS13
	state.NegotiatedProtocol = "h3"
	state.CipherSuite = uint16(e.eventArg >> 1)
	state.DidResume = e.eventArg&(1<<17) != 0
	return peer, state, buf[end:], nil
}

func (e *serverEngine) read(id uint64, data []byte) (int, bool, error) {
	e.eventKind = 0
	n := int(C.ftn_server_read(e.p, C.uint64_t(id), ptr(data), C.size_t(len(data)), &e.eventKind))
	if n < 0 || n > len(data) {
		return 0, false, errProtocol
	}
	return n, e.eventKind != 0, nil
}

func (e *serverEngine) setIdentity(nickname string) error {
	name := []byte(nickname)
	if C.ftn_server_identity(e.p, ptr(name), C.size_t(len(name)), 0) < 0 {
		return errBridge
	}
	return nil
}

func (e *serverEngine) usesIdentity(nickname string) bool {
	name := []byte(nickname)
	return C.ftn_server_identity(e.p, ptr(name), C.size_t(len(name)), 1) != 0
}

func (e *serverEngine) count() int { return int(C.ftn_server_count(e.p)) }

func (e *serverEngine) event(buf []byte) (uint32, uint64, bool, int, error) {
	e.eventKind, e.eventStream, e.eventArg = 0, 0, 0
	n := int(C.ftn_server_event(e.p, &e.eventKind, &e.eventStream, &e.eventArg, ptr(buf), C.size_t(len(buf))))
	if n < 0 || n > len(buf) {
		return 0, 0, false, 0, errProtocol
	}
	return uint32(e.eventKind), uint64(e.eventStream), e.eventArg&1 != 0, n, nil
}

func (e *serverEngine) headers(id uint64, metadata []byte) error {
	if C.ftn_server_headers(e.p, C.uint64_t(id), ptr(metadata), C.size_t(len(metadata))) < 0 {
		return errProtocol
	}
	return nil
}

func (e *serverEngine) send(id uint64, data []byte) (int, error) {
	n := int(C.ftn_server_send(e.p, C.uint64_t(id), ptr(data), C.size_t(len(data))))
	if n < 0 || n > len(data) {
		return 0, errProtocol
	}
	return n, nil
}

func (e *serverEngine) fin(id uint64) error {
	if C.ftn_server_fin(e.p, C.uint64_t(id)) < 0 {
		return errProtocol
	}
	return nil
}

func (e *serverEngine) reset(id uint64) { C.ftn_server_reset(e.p, C.uint64_t(id)) }
func (e *serverEngine) shutdown()       { C.ftn_server_shutdown(e.p) }
