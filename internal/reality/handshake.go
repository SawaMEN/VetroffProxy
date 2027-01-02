// Package reality authenticates TLS 1.3 handshakes owned by Mozilla NSS.
// No socket I/O, TLS record processing or HTTP credentials enter this package.
package reality

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"sync"
	"time"

	id "github.com/SawaMEN/VetroffProxy/internal/realityidentity"
	"golang.org/x/crypto/cryptobyte"
)

const (
	maxHello   = 65536
	maxSkew    = 60 // seconds, inclusive
	maxEntries = 8192
)

type Client struct {
	name    string
	public  [32]byte
	shortID [8]byte
}

func (c *Client) Name() string        { return c.name }
func (c *Client) PublicKey() [32]byte { return c.public }

func NewClient(name string, cfg id.ClientIdentity) (*Client, error) {
	if !validName(name) || cfg.MLDSA65Verify != "" || cfg.Validate() != nil {
		return nil, ErrConfig
	}
	key, _ := base64.RawURLEncoding.DecodeString(cfg.PublicKey)
	short, _ := id.ParseShortID(cfg.ShortID)
	return &Client{name, [32]byte(key), short}, nil
}

// Server owns the validated identity of a listener.
type Server struct {
	name    string
	private *ecdh.PrivateKey
	ids     [][8]byte
	*ReplayCache
}

// ReplayCache is shared by the listeners of one SDK server. It holds no
// private keys. Each listener reloads and validates its own identity.
type ReplayCache struct {
	mu    sync.Mutex
	swept int64
	seen  map[[32]byte]int64
}

func (s *Server) Name() string { return s.name }

func NewServer(name string, cfg id.ServerIdentity) (*Server, error) {
	if !validName(name) || cfg.MLDSA65Seed != "" || cfg.Validate() != nil {
		return nil, ErrConfig
	}
	key, _ := base64.RawURLEncoding.DecodeString(cfg.PrivateKey)
	defer clear(key)
	priv, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		return nil, ErrConfig
	}
	s := &Server{name: name, private: priv, ReplayCache: new(ReplayCache)}
	for _, str := range cfg.ShortIDs {
		v, _ := id.ParseShortID(str)
		s.ids = append(s.ids, v)
	}
	return s, nil
}

func (s *Server) admit(token [32]byte, timestamp, now int64, short []byte) bool {
	if timestamp < now-maxSkew || timestamp > now+maxSkew {
		return false
	}
	allowed := 0
	for _, want := range s.ids {
		allowed |= subtle.ConstantTimeCompare(want[:], short)
	}
	if allowed != 1 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = make(map[[32]byte]int64)
	}
	if now != s.swept {
		for k, expires := range s.seen {
			if expires < now {
				delete(s.seen, k)
			}
		}
		s.swept = now
	}
	if _, ok := s.seen[token]; ok || len(s.seen) >= maxEntries {
		return false
	}
	s.seen[token] = timestamp + maxSkew
	return true
}

// Read the exact wire encodings, including opaque extensions in the AAD.
// NSS independently parses the hello and negotiates TLS 1.3 and ALPN.
func helloFields(msg []byte, name string, quic bool) (share, proof []byte) {
	if len(msg) < 71 || len(msg) > maxHello || binary.BigEndian.Uint32(msg) != 1<<24|uint32(len(msg)-4) ||
		msg[4] != 3 || msg[5] != 3 || (!quic && msg[38] != 32) || (quic && msg[38] != 0) {
		return nil, nil
	}
	if !quic {
		proof = msg[39:71]
	}
	b := cryptobyte.String(msg[39+int(msg[38]):])
	var suites, methods, ext cryptobyte.String
	if !b.ReadUint16LengthPrefixed(&suites) || len(suites) < 2 || len(suites)%2 != 0 ||
		!b.ReadUint8LengthPrefixed(&methods) || !bytes.Equal(methods, []byte{0}) ||
		!b.ReadUint16LengthPrefixed(&ext) || !b.Empty() {
		return nil, nil
	}
	var sni, groups, h3, params bool
	var hybrid, plain []byte
	for !ext.Empty() {
		var typ uint16
		var v, list cryptobyte.String
		if !ext.ReadUint16(&typ) || !ext.ReadUint16LengthPrefixed(&v) {
			return nil, nil
		}
		switch typ {
		case 0:
			var host cryptobyte.String
			var kind uint8
			if sni || !v.ReadUint16LengthPrefixed(&list) || !v.Empty() || !list.ReadUint8(&kind) || kind != 0 ||
				!list.ReadUint16LengthPrefixed(&host) || !list.Empty() || string(host) != name {
				return nil, nil
			}
			sni = true
		case 16: // ALPN
			if quic {
				if h3 || !v.ReadUint16LengthPrefixed(&list) || !v.Empty() {
					return nil, nil
				}
				// NSS may insert a GREASE ALPN alongside h3.
				grease := false
				for !list.Empty() {
					var protocol cryptobyte.String
					if !list.ReadUint8LengthPrefixed(&protocol) {
						return nil, nil
					}
					switch {
					case string(protocol) == "h3" && !h3:
						h3 = true
					case !grease && len(protocol) == 2 && protocol[0] == protocol[1] && protocol[0]&15 == 10:
						grease = true
					default:
						return nil, nil
					}
				}
				if !h3 {
					return nil, nil
				}
			}
		case 57: // quic_transport_parameters
			if quic {
				if params || v.Empty() {
					return nil, nil
				}
				params = true
			}
		case 0xff56: // Vetroff QUIC v1, never a TLS session ID
			if !quic || proof != nil || len(v) != 33 || v[0] != 1 {
				return nil, nil
			}
			proof = v[1:]
		case 41, 42: // PSK, early_data
			return nil, nil
		case 51:
			if groups || !v.ReadUint16LengthPrefixed(&list) || !v.Empty() {
				return nil, nil
			}
			groups = true
			for !list.Empty() {
				var group uint16
				var data cryptobyte.String
				if !list.ReadUint16(&group) || !list.ReadUint16LengthPrefixed(&data) {
					return nil, nil
				}
				switch group {
				case 4588: // X25519MLKEM768
					if hybrid != nil || len(data) != 1184+32 {
						return nil, nil
					}
					hybrid = data[1184:]
				case 29:
					if plain != nil || hybrid == nil || len(data) != 32 {
						return nil, nil
					}
					plain = data
				}
			}
		}
	}
	if !sni || hybrid == nil || proof == nil || (quic && (!h3 || !params)) {
		return nil, nil
	}
	if plain != nil {
		return plain, proof
	}
	return hybrid, proof
}

type Handshake struct {
	quic   bool
	client *Client
	server *Server
	auth   []byte
	signer ed25519.PrivateKey
	peer   ed25519.PublicKey
	next   int
}

// The numbers are part of the private NSS patch ABI.
const (
	sealHello = 1 + iota
	checkLeaf
	verifyTranscript
	openHello
	issueLeaf
	signTranscript
)

func (c *Client) Start() *Handshake     { return &Handshake{client: c, next: sealHello} }
func (s *Server) Start() *Handshake     { return &Handshake{server: s, next: openHello} }
func (c *Client) StartQUIC() *Handshake { return &Handshake{client: c, quic: true, next: sealHello} }
func (s *Server) StartQUIC() *Handshake { return &Handshake{server: s, quic: true, next: openHello} }
func (h *Handshake) Complete() bool     { return h.next == -1 }
func (h *Handshake) Close() {
	clear(h.auth)
	clear(h.signer)
	*h = Handshake{}
}

// Step is called synchronously from one NSS socket. No callback buffer is retained.
func (h *Handshake) Step(op int, in, out []byte) int {
	if op != h.next || op < sealHello || op > signTranscript {
		h.next = 0
		return 0
	}
	h.next = 0
	n := 1
	switch op {
	case sealHello:
		if !h.seal(in, out, time.Now().Unix()) {
			return 0
		}
		h.next = checkLeaf
	case checkLeaf:
		if !h.check(in) {
			return 0
		}
		h.next = verifyTranscript
	case verifyTranscript:
		if !validHash(in) || len(out) != 64 || !ed25519.Verify(h.peer, transcript(in), out) {
			return 0
		}
		h.next = -1
	case openHello:
		if !h.open(in, time.Now().Unix()) {
			return 0
		}
		h.next = issueLeaf
	case issueLeaf:
		n = h.issue(out)
		if n == 0 {
			return 0
		}
		h.next = signTranscript
	case signTranscript:
		if !validHash(in) || len(out) != 64 {
			return 0
		}
		n = copy(out, ed25519.Sign(h.signer, transcript(in)))
		h.next = -1
	}
	return n
}

func (h *Handshake) derive(secret, random []byte) cipher.AEAD {
	if len(secret) != 32 || subtle.ConstantTimeCompare(secret, make([]byte, 32)) == 1 {
		return nil
	}
	info := "REALITY"
	if h.quic {
		info = "VetroffProxy REALITY QUIC v1"
	}
	key, err := hkdf.Key(sha256.New, secret, random[:20], info, 32)
	if err != nil {
		return nil
	}
	h.auth = key
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}
	return aead
}

func (h *Handshake) seal(secret, hello []byte, now int64) bool {
	_, proof := helloFields(hello, h.client.name, h.quic)
	if proof == nil || now < 0 || now > 1<<32-1 {
		return false
	}
	aead := h.derive(secret, hello[6:38])
	if aead == nil {
		return false
	}
	var payload [16]byte
	payload[1] = 1 // Vetroff REALITY client version 0.1.0, reserved byte zero
	binary.BigEndian.PutUint32(payload[4:], uint32(now))
	copy(payload[8:], h.client.shortID[:])
	clear(proof)
	tag := aead.Seal(nil, hello[26:38], payload[:], hello)
	copy(proof, tag)
	return true
}

func (h *Handshake) open(body []byte, now int64) bool {
	if len(body) > maxHello-4 {
		return false
	}
	hello := binary.BigEndian.AppendUint32(nil, 1<<24|uint32(len(body)))
	hello = append(hello, body...)
	share, proof := helloFields(hello, h.server.name, h.quic)
	peer, err := ecdh.X25519().NewPublicKey(share)
	if err != nil {
		return false
	}
	secret, err := h.server.private.ECDH(peer)
	if err != nil {
		return false
	}
	defer clear(secret)
	aead := h.derive(secret, hello[6:38])
	if aead == nil {
		return false
	}
	token := [32]byte(proof)
	clear(proof)
	payload, err := aead.Open(nil, hello[26:38], token[:], hello)
	if err != nil || len(payload) != 16 || payload[3] != 0 {
		return false
	}
	defer clear(payload)
	return h.server.admit(token, int64(binary.BigEndian.Uint32(payload[4:])), now, payload[8:])
}

func (h *Handshake) mac(pub ed25519.PublicKey) []byte {
	m := hmac.New(sha512.New, h.auth)
	m.Write(pub)
	return m.Sum(nil)
}

func (h *Handshake) issue(out []byte) int {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return 0
	}
	h.signer = priv
	now := time.Now()
	cert := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, priv)
	if err != nil || len(der) < 64 || len(der) > len(out) {
		return 0
	}
	// REALITY carries a MAC in the final Ed25519 signature BIT STRING.
	copy(der[len(der)-64:], h.mac(pub))
	return copy(out, der)
}

func (h *Handshake) check(der []byte) bool {
	if len(der) > 4096 {
		return false
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.SignatureAlgorithm != x509.PureEd25519 {
		return false
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !hmac.Equal(cert.Signature, h.mac(pub)) {
		return false
	}
	h.peer = bytes.Clone(pub)
	return true
}

func validHash(hash []byte) bool { return len(hash) == 32 || len(hash) == 48 }

func transcript(hash []byte) []byte {
	p := append(bytes.Repeat([]byte{0x20}, 64), "TLS 1.3, server CertificateVerify\x00"...)
	return append(p, hash...)
}
