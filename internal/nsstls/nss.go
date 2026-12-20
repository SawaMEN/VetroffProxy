//go:build nss && cgo && linux

// Package nsstls provides experimental NSS TLS 1.3 over Go-managed TCP
// sockets. It does not implement Firefox Necko or Firefox fingerprint parity.
package nsstls

/*
#cgo pkg-config: nss nspr
#include <stdlib.h>
#include "bridge.h"
*/
import "C"

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/SawaMEN/VetroffProxy/internal/browserprofile"
	"github.com/SawaMEN/VetroffProxy/internal/h2profile"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/http"
	"os"
	"runtime/cgo"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

type Transport interface {
	http.RoundTripper
	CloseIdleConnections()
}

var initOnce sync.Once
var initError error

func initNSS() {
	if code := C.ft_init(); code != 0 {
		initError = fmt.Errorf(i18n.Text("NSS initialization failed: %d"), code)
	}
}

func NewTransport(config *tls.Config) (Transport, error) {
	return NewTransportWithProfile(config, "")
}
func NewTransportWithProfile(config *tls.Config, profile string) (Transport, error) {
	return NewTransportWithProfiles(config, profile, "")
}
func NewTransportWithProfiles(config *tls.Config, profile, clientProfile string) (Transport, error) {
	return NewTransportWithDialer(config, profile, clientProfile, nil)
}

// NewTransportWithDialer accepts a caller-owned TCP dial implementation.
// Only socket creation is delegated; NSS still owns TLS, ALPN and trust.
func NewTransportWithDialer(config *tls.Config, profile, clientProfile string, dial func(context.Context, string, string) (net.Conn, error)) (Transport, error) {
	return newTransport(config, profile, clientProfile, dial, nil)
}

func newTransport(config *tls.Config, profile, clientProfile string, dial func(context.Context, string, string) (net.Conn, error), cfg *reality.Client) (Transport, error) {
	if config == nil {
		return nil, errors.New("NSS TLS config is nil")
	}
	if err := h2profile.Validate(profile); err != nil {
		return nil, err
	}
	if err := checkClientProfile(clientProfile); err != nil {
		return nil, err
	}
	if config.InsecureSkipVerify {
		return nil, i18n.Error("TLS verification cannot be disabled")
	}
	if config.VerifyPeerCertificate != nil {
		return nil, i18n.Error("unsupported NSS certificate callback (use VerifyConnection)")
	}
	// This constructor returns an HTTP/2-only transport. HTTP/1.1 ALPN
	// belongs to DialTLSContextWithProfile (WSS); advertising h1 here
	// would send H2 frames over a negotiated h1 TLS connection.
	if len(config.NextProtos) != 0 && (len(config.NextProtos) != 1 || config.NextProtos[0] != "h2") {
		return nil, errors.New("NSS HTTP/2 transport requires h2 ALPN")
	}
	if config.MinVersion > tls.VersionTLS13 || (config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13) {
		return nil, errors.New("NSS HTTP/2 transport requires TLS 1.3 within the configured version range")
	}
	if len(config.Certificates) > 0 || config.GetClientCertificate != nil {
		return nil, errors.New("NSS adapter does not support TLS client certificates")
	}
	initOnce.Do(initNSS)
	if initError != nil {
		return nil, initError
	}
	config = config.Clone()
	var sessions *sessionCache
	if !config.SessionTicketsDisabled {
		sessions = &sessionCache{}
	}
	h1 := &http.Transport{TLSClientConfig: config.Clone(), DisableCompression: true, IdleConnTimeout: 90 * time.Second}
	if err := h2profile.Configure(h1, profile); err != nil {
		return nil, err
	}
	transport, err := http2.ConfigureTransports(h1)
	if err != nil {
		return nil, err
	}
	// ConfigureTransports installs a no-dial pool intended for h1's ALPN
	// handoff. This adapter returns h2 directly and must own its dial pool.
	transport.ConnPool = nil
	if dial == nil {
		dial = (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext
	}
	transport.DialTLSContext = func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		setup, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		raw, err := dial(setup, network, addr)
		if err != nil {
			if raw != nil {
				_ = raw.Close()
			}
			return nil, err
		}
		if raw == nil {
			return nil, errors.New("NSS outer dialer returned a nil connection")
		}
		if err := setup.Err(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			raw.Close()
			return nil, err
		}
		if config.ServerName != "" {
			host = config.ServerName
		}
		secure, err := wrapSession(setup, raw, host, config, clientProfile, sessions, addr, cfg)
		if err != nil {
			return nil, err
		}
		return h2profile.WrapNSSConn(secure, profile), nil
	}
	return transport, nil
}

// ioFailure is immutable once published. Read/Write reset fault state once per public operation. Successful
// Go callbacks require no shared-state lock or atomic store.
// Error allocations occur only on actual failures; cancellation and NSS
// closing can overlap read and write callbacks.
type ioFailure struct{ err error }

type conn struct {
	reality               *reality.Handshake
	raw                   net.Conn
	fd                    *C.PRFileDesc
	handle                cgo.Handle
	readMu, writeMu       sync.Mutex
	closeOnce             sync.Once
	closed                atomic.Bool
	readFault, writeFault atomic.Pointer[ioFailure]
	verifyErr             error
	serverName            string
	protocol              string
	roots                 *x509.CertPool
	certificates          []*x509.Certificate
	verifiedChains        [][]*x509.Certificate
	verifyConnection      func(tls.ConnectionState) error
	currentTime           func() time.Time
	sessions              *sessionCache
	sessionKey            string
	didResume             bool
	cipherSuite           uint16
	verified              bool
}

func wrapConfigWithProfile(ctx context.Context, raw net.Conn, name string, config *tls.Config, profile string) (*conn, error) {
	return wrapSession(ctx, raw, name, config, profile, nil, "", nil)
}

func wrapSession(ctx context.Context, raw net.Conn, name string, config *tls.Config, profile string, sessions *sessionCache, addr string, cfg *reality.Client) (*conn, error) {
	if raw == nil {
		return nil, errors.New("NSS TLS connection is nil")
	}
	if err := checkClientProfile(profile); err != nil {
		raw.Close()
		return nil, err
	}
	var profileID C.int
	if browserprofile.IsFirefox(profile) {
		profileID = 1
	}
	protocol := "h2"
	if cfg != nil && config.NextProtos == nil {
		// The explicitly requested raw interop stream has no ALPN. Every
		// HTTP carrier constructed by NewRealityTransport requires h2.
		protocol = ""
	}
	if len(config.NextProtos) != 0 {
		if len(config.NextProtos) != 1 || (config.NextProtos[0] != "h2" && config.NextProtos[0] != "http/1.1") {
			raw.Close()
			return nil, i18n.Error("unsupported NSS ALPN")
		}
		protocol = config.NextProtos[0]
	}
	// The NSPR I/O layer needs real local and remote IP socket addresses.
	// Reject an incompatible callback connection before allocating a cgo handle.
	localAddr, remoteAddr := raw.LocalAddr(), raw.RemoteAddr()
	if localAddr == nil || remoteAddr == nil {
		raw.Close()
		return nil, errors.New("NSS requires local and remote TCP socket addresses")
	}
	local, _, localErr := net.SplitHostPort(localAddr.String())
	remote, _, remoteErr := net.SplitHostPort(remoteAddr.String())
	if localErr != nil || remoteErr != nil || local == "" || remote == "" {
		raw.Close()
		return nil, errors.New("NSS requires local and remote IP socket addresses")
	}
	cprotocol := C.CString(protocol)
	defer C.free(unsafe.Pointer(cprotocol))
	c := &conn{raw: raw, serverName: name, protocol: protocol, roots: config.RootCAs, verifyConnection: config.VerifyConnection, currentTime: config.Time}
	c.sessions, c.sessionKey = sessions, addr+"\x00"+name+"\x00"+protocol+"\x00"+profile
	c.handle = cgo.NewHandle(c)
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	clocal := C.CString(local)
	defer C.free(unsafe.Pointer(clocal))
	cremote := C.CString(remote)
	defer C.free(unsafe.Pointer(cremote))
	var code C.int
	c.fd = C.ft_new(C.uintptr_t(c.handle), cname, clocal, cremote, cprotocol, profileID, &code)
	if c.fd == nil {
		c.handle.Delete()
		raw.Close()
		return nil, fmt.Errorf(i18n.Text("NSS connection settings: %d"), code)
	}
	if cfg != nil {
		c.reality = cfg.Start()
		defer c.reality.Close()
		key := cfg.PublicKey()
		if sessions != nil || C.ft_reality_enable(c.fd, C.uintptr_t(c.handle), (*C.uchar)(&key[0])) == 0 {
			c.Close()
			return nil, reality.ErrUnavailable
		}
	}
	var cached session
	if sessions != nil {
		cached = sessions.take(c.sessionKey)
		var token unsafe.Pointer
		if len(cached.token) > 0 {
			token = unsafe.Pointer(&cached.token[0])
		}
		result := C.ft_sessions(c.fd, C.uintptr_t(c.handle), token, C.uint(len(cached.token)))
		if result < 0 {
			c.Close()
			return nil, errors.New("NSS external session cache setup failed")
		}
		if result > 0 {
			cached = session{}
		}
	}
	// Cancellation closes Go's socket, which unblocks any NSS I/O callback.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	result := C.ft_handshake(c.fd, cprotocol, &code)
	stopped := stop()
	if result < 0 || !stopped || ctx.Err() != nil {
		c.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if c.verifyErr != nil {
			return nil, c.verifyErr
		}
		return nil, fmt.Errorf(i18n.Text("NSS handshake/ALPN failed: %d"), code)
	}
	resumed := C.ft_resumed(c.fd)
	if resumed < 0 {
		c.Close()
		return nil, errors.New("NSS invalid handshake state or unexpected early data")
	}
	c.didResume = resumed == 1
	if cfg != nil {
		if c.didResume || !c.reality.Complete() {
			c.Close()
			return nil, reality.ErrConfig
		}
		c.verified = true
	}
	if c.didResume {
		c.certificates = cached.certificates
		// NSS skips its authentication hook on resumption. Recheck the saved
		// chain and the caller's trust/pin callback before exposing the socket.
		if ft_go_verify(C.uintptr_t(c.handle)) == 0 {
			c.Close()
			return nil, c.verifyErr
		}
	}
	if !c.verified {
		c.Close()
		return nil, errors.New("NSS handshake completed without certificate verification")
	}
	_ = raw.SetDeadline(time.Time{})
	return c, nil
}

// serverMaterial validates a static certificate snapshot before handing it to
// NSS. Only exportable RSA/ECDSA keys and leaf-first DER chains are supported.
func serverMaterial(certificate *tls.Certificate) (chain, key []byte, err error) {
	if certificate == nil || len(certificate.Certificate) == 0 || len(certificate.Certificate) > 16 {
		return nil, nil, errors.New("NSS server requires a certificate chain of 1–16 certificates")
	}
	if len(certificate.OCSPStaple) != 0 || len(certificate.SignedCertificateTimestamps) != 0 || len(certificate.SupportedSignatureAlgorithms) != 0 {
		return nil, nil, errors.New("NSS server does not yet support custom certificate extensions or signature policy")
	}
	var leaf *x509.Certificate
	for i, der := range certificate.Certificate {
		if len(der) == 0 || len(der) > 1<<20 {
			return nil, nil, errors.New("NSS server certificate exceeds bounds")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, errors.New("NSS server certificate is invalid")
		}
		if i == 0 {
			leaf = cert
		}
		chain = binary.BigEndian.AppendUint32(chain, uint32(len(der)))
		chain = append(chain, der...)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, nil, errors.New("NSS server certificate is outside its validity period")
	}
	switch k := certificate.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if k == nil {
			return nil, nil, errors.New("NSS server private key is nil")
		}
	case *ecdsa.PrivateKey:
		if k == nil {
			return nil, nil, errors.New("NSS server private key is nil")
		}
	default:
		return nil, nil, errors.New("NSS server requires an exportable RSA or ECDSA private key")
	}
	signer := certificate.PrivateKey.(crypto.Signer)
	pub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(pub, leaf.RawSubjectPublicKeyInfo) {
		return nil, nil, errors.New("NSS server certificate and private key do not match")
	}
	key, err = x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil || len(key) == 0 || len(key) > 1<<20 {
		clear(key)
		return nil, nil, errors.New("NSS server cannot encode private key")
	}
	return chain, key, nil
}

// ValidateServerCertificate checks a snapshot using the real NSS certificate
// and private-key import path before a server starts or publishes a reload.
func ValidateServerCertificate(certificate *tls.Certificate) error {
	chain, key, err := serverMaterial(certificate)
	if err != nil {
		return err
	}
	defer clear(key)
	initOnce.Do(initNSS)
	if initError != nil {
		return initError
	}
	var code C.int
	if C.ft_validate_server_cert((*C.uchar)(unsafe.Pointer(&chain[0])), C.uint(len(chain)),
		(*C.uchar)(unsafe.Pointer(&key[0])), C.uint(len(key)), &code) < 0 {
		return fmt.Errorf("NSS server certificate configuration failed: %d", code)
	}
	return nil
}

// ServerIdentity owns one reference to a named NSS token. Release it only
// after destroying the corresponding native users. Do not copy.
type ServerIdentity struct {
	*serverToken
	closed bool
}

type serverToken struct {
	slot     unsafe.Pointer
	dir      string
	nickname string
	id       [sha256.Size]byte
	refs     int
}

// NSS indexes certificates process-wide. Multiple listeners with exactly
// the same chain and key must share one token until the last listener and
// its connections have released it. Never cache the unencrypted key.
var serverTokens = struct {
	sync.Mutex
	live map[[sha256.Size]byte]*serverToken
}{live: make(map[[sha256.Size]byte]*serverToken)}

// RegisterServerIdentity validates every supplied pair, even on a cache hit.
// The default NSS database and trust policy are unchanged. Only tmpfs may
// hold the encrypted, per-identity database.
func RegisterServerIdentity(certificate *tls.Certificate) (*ServerIdentity, error) {
	chain, key, err := serverMaterial(certificate)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	initOnce.Do(initNSS)
	if initError != nil {
		return nil, initError
	}
	var id [sha256.Size]byte
	digest := sha256.New()
	digest.Write(chain)
	digest.Write(key)
	digest.Sum(id[:0])
	serverTokens.Lock()
	defer serverTokens.Unlock()
	if token := serverTokens.live[id]; token != nil {
		token.refs++
		return &ServerIdentity{serverToken: token}, nil
	}
	dir, err := os.MkdirTemp("/dev/shm", "vetroff-nss-")
	if err != nil {
		return nil, fmt.Errorf("NSS server identity requires private tmpfs: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil || fs.Type != unix.TMPFS_MAGIC {
		return nil, errors.New("NSS server identity directory must be on tmpfs")
	}
	var tokenRandom [12]byte
	if _, err := rand.Read(tokenRandom[:]); err != nil {
		return nil, err
	}
	token := "vetroff-" + hex.EncodeToString(tokenRandom[:])
	nickname := token + ":server"
	// Keep the PIN out of arguments, logs and immutable Go strings.
	var randomPIN [32]byte
	if _, err := rand.Read(randomPIN[:]); err != nil {
		return nil, err
	}
	defer clear(randomPIN[:])
	var pin [65]byte
	hex.Encode(pin[:64], randomPIN[:])
	defer clear(pin[:])
	spec := C.CString("configDir='sql:" + dir + "' tokenDescription='" + token + "' flags=passwordRequired")
	defer C.free(unsafe.Pointer(spec))
	name := C.CString(nickname)
	defer C.free(unsafe.Pointer(name))
	var code C.int
	slot := C.ft_register_server_identity(spec, (*C.char)(unsafe.Pointer(&pin[0])), name,
		(*C.uchar)(unsafe.Pointer(&chain[0])), C.uint(len(chain)),
		(*C.uchar)(unsafe.Pointer(&key[0])), C.uint(len(key)), &code)
	if slot == nil {
		return nil, fmt.Errorf("NSS server identity registration failed: %d", code)
	}
	ok = true
	entry := &serverToken{slot: slot, dir: dir, nickname: nickname, id: id, refs: 1}
	serverTokens.live[id] = entry
	return &ServerIdentity{serverToken: entry}, nil
}

// Nickname is the opaque certificate selector expected by nss-rs. It is not
// a TLS hostname, trust anchor, filename or credential.
func (i *ServerIdentity) Nickname() string { return i.nickname }

// Close removes the token and its encrypted temporary database. A failed
// token close leaves the RAM-backed directory intact for a retry.
func (i *ServerIdentity) Close() error {
	serverTokens.Lock()
	defer serverTokens.Unlock()
	if i.closed || i.serverToken == nil {
		return nil
	}
	if i.refs > 1 {
		i.refs--
		i.closed = true
		return nil
	}
	if i.slot != nil {
		var code C.int
		if C.ft_close_server_identity(i.slot, &code) < 0 {
			return fmt.Errorf("NSS server identity close failed: %d", code)
		}
		i.slot = nil
		delete(serverTokens.live, i.id)
	}
	if i.dir != "" {
		if err := os.RemoveAll(i.dir); err != nil {
			return fmt.Errorf("NSS server identity cleanup failed: %w", err)
		}
		i.dir = ""
	}
	i.closed = true
	return nil
}

// probeServerIdentity uses the same lookup and NSS configuration that the
// pinned nss-rs server uses. Callers must retain the token while probing.
func probeServerIdentity(nickname string) error {
	name := C.CString(nickname)
	defer C.free(unsafe.Pointer(name))
	var code C.int
	if C.ft_probe_server_identity(name, &code) < 0 {
		return fmt.Errorf("NSS server identity lookup failed: %d", code)
	}
	return nil
}

// serverALPN converts preference order into NSS's fallback-first format.
// Reject empty, duplicated and unsupported protocol sets before network I/O.
func serverALPN(protocols []string) ([]byte, error) {
	if len(protocols) == 0 || len(protocols) > 2 {
		return nil, errors.New("NSS server requires h2 or http/1.1 ALPN")
	}
	var alpn []byte
	for _, p := range protocols {
		if p != "h2" && p != "http/1.1" {
			return nil, errors.New("unsupported NSS server ALPN")
		}
	}
	if len(protocols) == 2 && protocols[0] == protocols[1] {
		return nil, errors.New("duplicate NSS server ALPN")
	}
	// SSL_SetNextProtoNego moves its first entry to the end of the list.
	last := protocols[len(protocols)-1]
	alpn = append(alpn, byte(len(last)))
	alpn = append(alpn, last...)
	for _, p := range protocols[:len(protocols)-1] {
		alpn = append(alpn, byte(len(p)))
		alpn = append(alpn, p...)
	}
	return alpn, nil
}

// AcceptTLSContext performs a native server-side TLS 1.3 handshake over an
// accepted raw TCP connection. It takes ownership of raw, including on failure.
// The caller supplies one immutable certificate snapshot and desired ALPN order.
// Client certificates, dynamic SNI certificate selection, session resumption and
// 0-RTT are intentionally unsupported. A missing ALPN is allowed only if HTTP/1.1
// is enabled; ConnectionState preserves the empty negotiated protocol in that case.
func AcceptTLSContext(ctx context.Context, raw net.Conn, certificate *tls.Certificate, protocols []string) (net.Conn, error) {
	return acceptContext(ctx, raw, certificate, protocols, nil)
}

func acceptContext(ctx context.Context, raw net.Conn, certificate *tls.Certificate, protocols []string, cfg *reality.Server) (net.Conn, error) {
	if raw == nil {
		return nil, errors.New("NSS TLS connection is nil")
	}
	success := false
	defer func() {
		if !success {
			_ = raw.Close()
		}
	}()
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := setup.Err(); err != nil {
		return nil, err
	}
	alpn, err := serverALPN(protocols)
	if err != nil {
		return nil, err
	}
	localAddr, remoteAddr := raw.LocalAddr(), raw.RemoteAddr()
	if localAddr == nil || remoteAddr == nil {
		return nil, errors.New("NSS requires local and remote TCP socket addresses")
	}
	local, _, localErr := net.SplitHostPort(localAddr.String())
	remote, _, remoteErr := net.SplitHostPort(remoteAddr.String())
	if localErr != nil || remoteErr != nil || local == "" || remote == "" {
		return nil, errors.New("NSS requires local and remote IP socket addresses")
	}
	var chain, key []byte
	if cfg == nil {
		chain, key, err = serverMaterial(certificate)
		if err != nil {
			return nil, err
		}
		defer clear(key)
	}
	initOnce.Do(initNSS)
	if initError != nil {
		return nil, initError
	}
	c := &conn{raw: raw}
	c.handle = cgo.NewHandle(c)
	clocal := C.CString(local)
	defer C.free(unsafe.Pointer(clocal))
	cremote := C.CString(remote)
	defer C.free(unsafe.Pointer(cremote))
	var code C.int
	c.fd = C.ft_server_new(C.uintptr_t(c.handle), clocal, cremote,
		(*C.uchar)(unsafe.Pointer(&alpn[0])), C.uint(len(alpn)),
		(*C.uchar)(unsafe.Pointer(unsafe.SliceData(chain))), C.uint(len(chain)),
		(*C.uchar)(unsafe.Pointer(unsafe.SliceData(key))), C.uint(len(key)), &code)
	clear(key)
	if c.fd == nil {
		c.handle.Delete()
		return nil, fmt.Errorf("NSS server connection settings: %d", code)
	}
	if cfg != nil {
		c.reality = cfg.Start()
		defer c.reality.Close()
		if C.ft_reality_enable(c.fd, C.uintptr_t(c.handle), nil) == 0 {
			c.Close()
			return nil, reality.ErrUnavailable
		}
	}
	stop := context.AfterFunc(setup, func() { _ = raw.Close() })
	var cipher C.uint16_t
	result := C.ft_server_handshake(c.fd, &cipher, &code)
	stopped := stop()
	if result < 0 || !stopped || setup.Err() != nil {
		c.Close()
		if err := setup.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("NSS server handshake/ALPN failed: %d", code)
	}
	if cfg != nil && (result != 1 || !c.reality.Complete() || c.serverName != cfg.Name()) {
		c.Close()
		return nil, reality.ErrConfig
	}
	switch result {
	case 0:
		if !slices.Contains(protocols, "http/1.1") {
			c.Close()
			return nil, errors.New("NSS server requires negotiated h2 ALPN")
		}
	case 1:
		c.protocol = "h2"
	case 2:
		c.protocol = "http/1.1"
	default:
		c.Close()
		return nil, errors.New("NSS server negotiated an unknown protocol")
	}
	c.cipherSuite = uint16(cipher)
	_ = raw.SetDeadline(time.Time{})
	success = true
	return c, nil
}

func (c *conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Clear any previous operation's I/O error exactly once, rather than
	// writing a shared state slot on every successful C -> Go read callback.
	c.readFault.Store(nil)
	var code C.int
	n := C.ft_read(c.fd, unsafe.Pointer(&p[0]), C.int(min(len(p), 1<<30)), &code)
	if n < 0 {
		if fault := c.readFault.Load(); fault != nil {
			return 0, fault.err
		}
		return 0, fmt.Errorf(i18n.Text("NSS read failed: %d"), code)
	}
	if n == 0 {
		return 0, io.EOF
	}
	return int(n), nil
}
func (c *conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Clear an earlier error at the start of a new NSS Write operation.
	// Successful raw socket callbacks do not need an atomic store.
	c.writeFault.Store(nil)
	var code C.int
	n := C.ft_write(c.fd, unsafe.Pointer(&p[0]), C.int(min(len(p), 1<<30)), &code)
	if n < 0 {
		if fault := c.writeFault.Load(); fault != nil {
			return 0, fault.err
		}
		return 0, fmt.Errorf(i18n.Text("NSS write failed: %d"), code)
	}
	if int(n) < len(p) {
		return int(n), io.ErrShortWrite
	}
	return int(n), nil
}
func (c *conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		err = c.raw.Close()
		// Wait for callbacks to unwind before freeing NSS state and cgo handle.
		c.readMu.Lock()
		c.writeMu.Lock()
		C.ft_close(c.fd)
		c.handle.Delete()
		c.writeMu.Unlock()
		c.readMu.Unlock()
	})
	return err
}
func (c *conn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *conn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
func (c *conn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, CipherSuite: c.cipherSuite, DidResume: c.didResume, NegotiatedProtocol: c.protocol, ServerName: c.serverName, PeerCertificates: c.certificates, VerifiedChains: c.verifiedChains}
}

//export ft_go_read
func ft_go_read(handle C.uintptr_t, buffer unsafe.Pointer, length C.int) C.int {
	c := cgo.Handle(handle).Value().(*conn)
	n, err := c.raw.Read(unsafe.Slice((*byte)(buffer), int(length)))
	// A successful C -> Go callback makes no bookkeeping updates. Errors
	// are scoped to the enclosing Read call and published immutably.
	if err != nil && !errors.Is(err, io.EOF) {
		c.readFault.Store(&ioFailure{err: err})
	}
	if n > 0 {
		return C.int(n)
	}
	if errors.Is(err, io.EOF) {
		return 0
	}
	if err != nil {
		return -1
	}
	return 0
}

//export ft_go_write
func ft_go_write(handle C.uintptr_t, buffer unsafe.Pointer, length C.int) C.int {
	c := cgo.Handle(handle).Value().(*conn)
	p := unsafe.Slice((*byte)(buffer), int(length))
	total := 0
	// NSPR's blocking send contract requires the complete buffer or an error.
	for total < len(p) {
		n, err := c.raw.Write(p[total:])
		total += n
		if err != nil || n == 0 {
			if err == nil {
				err = io.ErrShortWrite
			}
			c.writeFault.Store(&ioFailure{err: err})
			return -1
		}
	}
	return C.int(total)
}

//export ft_go_server_name
func ft_go_server_name(handle C.uintptr_t, buffer unsafe.Pointer, length C.int) {
	c := cgo.Handle(handle).Value().(*conn)
	if length > 0 && length <= 255 {
		c.serverName = string(C.GoBytes(buffer, length))
	}
}

//export ft_go_cert
func ft_go_cert(handle C.uintptr_t, buffer unsafe.Pointer, length C.int) C.int {
	c := cgo.Handle(handle).Value().(*conn)
	if length <= 0 || length > 1<<20 || len(c.certificates) >= 16 {
		return 0
	}
	cert, err := x509.ParseCertificate(C.GoBytes(buffer, length))
	if err != nil {
		c.verifyErr = err
		return 0
	}
	c.certificates = append(c.certificates, cert)
	return 1
}

//export ft_go_verify
func ft_go_verify(handle C.uintptr_t) C.int {
	c := cgo.Handle(handle).Value().(*conn)
	if len(c.certificates) == 0 {
		c.verifyErr = errors.New(i18n.Text("NSS peer provided no certificate"))
		return 0
	}
	intermediates := x509.NewCertPool()
	for _, cert := range c.certificates[1:] {
		intermediates.AddCert(cert)
	}
	options := x509.VerifyOptions{DNSName: c.serverName, Roots: c.roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if c.currentTime != nil {
		options.CurrentTime = c.currentTime()
	}
	c.verifiedChains, c.verifyErr = c.certificates[0].Verify(options)
	if c.verifyErr != nil {
		return 0
	}
	if c.verifyConnection != nil {
		c.verifyErr = c.verifyConnection(c.ConnectionState())
		if c.verifyErr != nil {
			return 0
		}
	}
	c.verified = true
	return 1
}

//export ft_go_ticket
func ft_go_ticket(handle C.uintptr_t, buffer unsafe.Pointer, length C.int, expires C.int64_t) {
	c := cgo.Handle(handle).Value().(*conn)
	if c.sessions == nil || !c.verified || length <= 0 || length > 64<<10 {
		return
	}
	c.sessions.put(c.sessionKey, session{token: C.GoBytes(buffer, length), certificates: c.certificates, expires: time.UnixMicro(int64(expires))})
}

// Version identifies the linked NSS library for measurement provenance.
func Version() string { return C.GoString(C.ft_version()) }

func checkClientProfile(name string) error {
	if err := ValidateClientProfile(name); err != nil {
		return err
	}
	if browserprofile.IsFirefox(name) && !SupportsFirefoxProfile(Version()) {
		return i18n.Error("Firefox TLS client profiles require NSS 3.130 or 3.135")
	}
	return nil
}

// DialTLSContext verifies TLS 1.3 and exactly the requested h2 or http/1.1 ALPN.
// It is used by native WSS; it does not emulate the Firefox HTTP stack.
func DialTLSContext(ctx context.Context, network, addr string, config *tls.Config) (net.Conn, error) {
	return DialTLSContextWithProfile(ctx, network, addr, config, "")
}
func DialTLSContextWithProfile(ctx context.Context, network, addr string, config *tls.Config, profile string) (net.Conn, error) {
	return DialTLSContextWithDialer(ctx, network, addr, config, profile, nil)
}

func DialTLSContextWithDialer(ctx context.Context, network, addr string, config *tls.Config, profile string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if config == nil {
		return nil, errors.New("NSS TLS config is nil")
	}
	if err := checkClientProfile(profile); err != nil {
		return nil, err
	}
	if config.InsecureSkipVerify || config.VerifyPeerCertificate != nil {
		return nil, i18n.Error("TLS verification cannot be disabled")
	}
	if config.MinVersion > tls.VersionTLS13 || (config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13) {
		return nil, errors.New("NSS TLS connection requires TLS 1.3 within the configured version range")
	}
	if len(config.Certificates) > 0 || config.GetClientCertificate != nil {
		return nil, errors.New("NSS adapter does not support TLS client certificates")
	}
	initOnce.Do(initNSS)
	if initError != nil {
		return nil, initError
	}
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if dial == nil {
		dial = (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext
	}
	raw, err := dial(setup, network, addr)
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("NSS outer dialer returned a nil connection")
	}
	name := config.ServerName
	if name == "" {
		name, _, err = net.SplitHostPort(addr)
		if err != nil {
			raw.Close()
			return nil, err
		}
	}
	secure, err := wrapConfigWithProfile(setup, raw, name, config, profile)
	if err != nil {
		// A typed nil *conn assigned directly to net.Conn is a non-nil
		// interface. Always return a genuine nil on handshake failure.
		return nil, err
	}
	return secure, nil
}
