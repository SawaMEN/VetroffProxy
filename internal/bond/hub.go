// Package bond is a bounded multi-node byte-stream carrier.
// The HTTPS/authentication layer is supplied by internal/tunnel. It is not MPQUIC.
package bond

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const Path = "/.well-known/vetroff-bond-v1"
const chunkSize = 32 << 10
const window = 8
const lifetime = 2 * time.Minute
const tombstoneGrace = 45 * time.Second
const maxOwnerTombstones = 1024
const headerSize = 49 // operation, 32-byte token, sequence, cumulative download ACK

var hubReplyBuffers = sync.Pool{New: func() any { return new([chunkSize]byte) }}

const (
	opOpen byte = iota
	opWrite
	opRead
	opFin
	opClose
	// Old hubs reject the new opcode before dialing. The mode is bound to
	// the token and echoed after the hub ID, before any stream bytes flow.
	opOpenExtended
)

type Mode byte

const (
	Plain Mode = iota
	Initial
	Adaptive
	InitialAdaptive
	UDPStream
)

func (m Mode) valid(target string) bool {
	if m == UDPStream {
		return target == ""
	}
	return m <= InitialAdaptive && len(target) > 0 && len(target) <= 512
}

type block struct {
	data  []byte
	eof   bool
	lanes bool
}
type session struct {
	mu                        sync.Mutex
	changed                   chan struct{}
	ready                     chan struct{}
	idle                      *time.Timer
	stopOwner                 func() bool
	target                    string
	owner                     string
	mode                      Mode
	conn                      net.Conn
	err                       error
	closed                    atomic.Bool
	writeClosed               bool
	hasFin                    bool
	finSeq                    uint64
	touched                   atomic.Int64
	tombstoneUntil            atomic.Int64
	nextUp, nextDown, ackDown uint64
	up, down                  map[uint64]block
	receiveBuffers            [window][]byte
	lanes                     map[io.ReadCloser]func()
}

func (s *session) signal() { close(s.changed); s.changed = make(chan struct{}) }
func (s *session) stop(err error) {
	s.mu.Lock()
	var laneClosers []func()
	if !s.closed.Load() {
		s.closed.Store(true)
		if s.stopOwner != nil {
			s.stopOwner()
		}
		if len(s.lanes) > 0 {
			laneClosers = make([]func(), 0, len(s.lanes))
			for body, closer := range s.lanes {
				if closer != nil {
					laneClosers = append(laneClosers, closer)
				} else {
					body := body
					laneClosers = append(laneClosers, func() { _ = body.Close() })
				}
			}
		}
		s.up = nil
		s.down = nil
		s.receiveBuffers = [window][]byte{}
		if s.idle != nil {
			s.idle.Stop()
		}
		s.err = err
		if s.conn != nil {
			s.conn.Close()
		}
		s.signal()
	}
	s.mu.Unlock()
	for _, closer := range laneClosers {
		closer()
	}
}

type Hub struct {
	identityOnce   sync.Once
	identity       [32]byte
	identityError  error
	Dial           func(context.Context, string) (net.Conn, error)
	DialExtended   func(dial, lifetime context.Context, target string, mode Mode) (net.Conn, error)
	Owner          func(context.Context) string
	SessionContext func(context.Context) context.Context
	MaxSessions    int
	mu             sync.Mutex
	sessions       map[string]*session
	lastSweep      time.Time
	closed         bool
}

// Tokens contain creation time and 192 random bits. Expired opens are rejected,
// while tombstones outlive the entire open retry window, preventing redial/replay.
func validToken(token []byte, now time.Time) bool {
	created := time.Unix(int64(binary.BigEndian.Uint64(token[:8])), 0)
	return !created.After(now.Add(5*time.Second)) && now.Sub(created) < 30*time.Second
}
func (h *Hub) get(ctx context.Context, token []byte, target string) (*session, error) {
	return h.getMode(ctx, token, target, Plain)
}
func (h *Hub) sweepLocked(now time.Time) []*session {
	nowUnix := now.UnixNano()
	var expired []*session
	for k, s := range h.sessions {
		if s.closed.Load() {
			if nowUnix > s.tombstoneUntil.Load() {
				delete(h.sessions, k)
			}
			continue
		}
		if nowUnix-s.touched.Load() > int64(lifetime) {
			expired = append(expired, s)
			delete(h.sessions, k)
		}
	}
	h.lastSweep = now
	return expired
}

func (h *Hub) getMode(ctx context.Context, token []byte, target string, mode Mode) (*session, error) {
	opening := target != "" || mode != Plain
	now := time.Now()
	owner := ""
	key := hex.EncodeToString(token)
	if h.Owner != nil {
		owner = h.Owner(ctx)
		key = owner + ":" + key
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, net.ErrClosed
	}
	if h.sessions == nil {
		h.sessions = make(map[string]*session)
	}
	var expired []*session
	// Lazy cleanup has no background timer and retains closed-session tombstones
	// only until their open token replay window expires.
	if now.Sub(h.lastSweep) > 5*time.Second {
		expired = h.sweepLocked(now)
	}

	s := h.sessions[key]
	if s != nil {
		h.mu.Unlock()
		for _, old := range expired {
			old.stop(net.ErrClosed)
		}
		if opening && (s.target != target || s.mode != mode) {
			return nil, errors.New("session target mismatch")
		}
		select {
		case <-s.ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return s, nil
	}
	if !opening || !validToken(token, now) {
		h.mu.Unlock()
		for _, old := range expired {
			old.stop(net.ErrClosed)
		}
		return nil, errors.New("unknown or expired session")
	}
	maxSessions := h.MaxSessions
	if maxSessions <= 0 {
		maxSessions = 256
	}
	countSessions := func() (active, ownerTombstones int) {
		for _, existing := range h.sessions {
			if !existing.closed.Load() {
				active++
			} else if owner != "" && existing.owner == owner {
				ownerTombstones++
			}
		}
		return active, ownerTombstones
	}
	active, ownerTombstones := countSessions()
	if active >= maxSessions || len(h.sessions) >= 4096 || (owner != "" && ownerTombstones >= maxOwnerTombstones) {
		// Sweep on demand before failing closed at capacity.
		expired = append(expired, h.sweepLocked(now)...)
		active, ownerTombstones = countSessions()
		if active >= maxSessions || len(h.sessions) >= 4096 || (owner != "" && ownerTombstones >= maxOwnerTombstones) {
			h.mu.Unlock()
			for _, old := range expired {
				old.stop(net.ErrClosed)
			}
			return nil, errors.New("session capacity reached")
		}
	}
	created := time.Unix(int64(binary.BigEndian.Uint64(token[:8])), 0)
	tombstone := created.Add(tombstoneGrace)
	if minTomb := now.Add(5 * time.Second); tombstone.Before(minTomb) {
		tombstone = minTomb
	}
	s = &session{mode: mode, target: target, owner: owner, changed: make(chan struct{}), ready: make(chan struct{}), up: make(map[uint64]block), down: make(map[uint64]block)}
	s.touched.Store(now.UnixNano())
	s.tombstoneUntil.Store(tombstone.UnixNano())
	s.idle = time.AfterFunc(lifetime, func() { s.stop(context.DeadlineExceeded) })
	sessionCtx := context.Background()
	if h.SessionContext != nil {
		sessionCtx = h.SessionContext(ctx)
	}
	stopOwner := context.AfterFunc(sessionCtx, func() { s.stop(context.Canceled) })
	s.mu.Lock()
	if s.closed.Load() {
		stopOwner()
	} else {
		s.stopOwner = stopOwner
	}
	s.mu.Unlock()
	h.sessions[key] = s
	h.mu.Unlock()
	for _, old := range expired {
		old.stop(net.ErrClosed)
	}
	// Dial belongs to the session, not the first HTTP attempt; losing that attempt
	// cannot create a second destination connection on a retry through another node.
	go func() {
		dialCtx, cancel := context.WithTimeout(sessionCtx, 10*time.Second)
		defer cancel()
		var conn net.Conn
		var err error
		if mode == Plain {
			conn, err = h.Dial(dialCtx, target)
		} else {
			conn, err = h.DialExtended(dialCtx, sessionCtx, target, mode)
		}
		s.mu.Lock()
		if s.closed.Load() {
			if conn != nil {
				conn.Close()
			}
			err = net.ErrClosed
		}
		s.conn = conn
		s.err = err
		if err != nil {
			s.closed.Store(true)
			if s.stopOwner != nil {
				s.stopOwner()
			}
			if s.idle != nil {
				s.idle.Stop()
			}
		}
		close(s.ready)
		s.signal()
		s.mu.Unlock()
		if err == nil {
			go s.upload()
			go s.download()
		}
	}()
	select {
	case <-s.ready:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Identity binds discovery and all entry paths to this running common exit.
func (h *Hub) Identity() (string, error) {
	h.identityOnce.Do(func() { _, h.identityError = rand.Read(h.identity[:]) })
	return hex.EncodeToString(h.identity[:]), h.identityError
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = h.Identity()
	if h.identityError != nil {
		http.Error(w, "hub initialization failed", 503)
		return
	}
	expected := r.Header.Get("X-Vetroff-Bond-Hub")
	if expected != "" && expected != hex.EncodeToString(h.identity[:]) {
		http.Error(w, "different hub", 409)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get(LaneHeader) == LaneVersion {
		h.serveLane(w, r)
		return
	}
	body, err := readBounded(r.Body, r.ContentLength, headerSize+chunkSize)
	if err != nil || len(body) < headerSize || len(body) > headerSize+chunkSize {
		http.Error(w, "bad frame", 400)
		return
	}
	h.serveFrame(w, r, body)
}

func (h *Hub) serveFrame(w http.ResponseWriter, r *http.Request, body []byte) {
	wait := time.Second
	if requested, err := time.ParseDuration(r.Header.Get("X-Vetroff-Bond-Wait")); err == nil {
		wait = max(20*time.Millisecond, min(time.Second, requested))
	}
	h.serveFrameWait(w, r, body, wait)
}

func (h *Hub) serveFrameWait(w http.ResponseWriter, r *http.Request, body []byte, wait time.Duration) {
	expected := r.Header.Get("X-Vetroff-Bond-Hub")
	op, token := body[0], body[1:33]
	seq := binary.BigEndian.Uint64(body[33:41])
	ack := binary.BigEndian.Uint64(body[41:49])
	payload := body[49:]
	mode := Plain
	if op == opOpenExtended {
		if len(payload) == 0 || Mode(payload[0]) == Plain || h.DialExtended == nil {
			http.Error(w, "unsupported bond mode", 400)
			return
		}
		mode, payload, op = Mode(payload[0]), payload[1:], opOpen
	}
	if op > opClose || (op != opOpen && op != opWrite && len(payload) != 0) || (op == opWrite && len(payload) == 0) {
		http.Error(w, "bad operation", 400)
		return
	}
	if op != opOpen && expected == "" {
		http.Error(w, "missing hub identity", 409)
		return
	}
	target := ""
	if op == opOpen {
		target = string(payload)
		if !mode.valid(target) {
			http.Error(w, "bad target", 400)
			return
		}
	}
	s, err := h.getMode(r.Context(), token, target, mode)
	if err != nil {
		http.Error(w, "session unavailable", 409)
		return
	}
	if op == opClose {
		s.stop(net.ErrClosed)
		w.WriteHeader(200)
		return
	}
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		http.Error(w, "session closed", 410)
		return
	}
	s.touched.Store(time.Now().UnixNano())
	if s.idle != nil {
		s.idle.Reset(lifetime)
	}
	switch op {
	case opOpen:
		s.mu.Unlock()
		w.Header().Set(LaneHeader, LaneVersion)
		w.WriteHeader(200)
		if mode == Plain {
			w.Write(h.identity[:])
		} else {
			var ack [33]byte
			copy(ack[:], h.identity[:])
			ack[32] = byte(mode)
			w.Write(ack[:])
		}
	case opWrite, opFin:
		if seq < s.nextUp {
			s.mu.Unlock()
			w.WriteHeader(200)
			return
		} // Already delivered: never write twice.
		if s.writeClosed || (s.hasFin && seq > s.finSeq) {
			s.mu.Unlock()
			http.Error(w, "session write closed", 409)
			return
		}
		if seq-s.nextUp >= window {
			s.mu.Unlock()
			http.Error(w, "send window full", 429)
			return
		}
		value := block{data: payload, eof: op == opFin}
		if previous, ok := s.up[seq]; ok {
			if previous.eof != value.eof || !bytes.Equal(previous.data, value.data) {
				s.mu.Unlock()
				http.Error(w, "conflicting duplicate", 409)
				return
			}
		} else {
			if op == opFin {
				if s.hasFin && s.finSeq != seq {
					s.mu.Unlock()
					http.Error(w, "conflicting duplicate", 409)
					return
				}
				s.hasFin = true
				s.finSeq = seq
			}
			s.up[seq] = value
			s.signal()
		}
		// Confirm only after the shared writer has delivered the block to the
		// one destination socket. A timed-out HTTP attempt can safely retry it.
		timer := time.NewTimer(wait)
		defer timer.Stop()
		for s.nextUp <= seq {
			if s.closed.Load() {
				s.mu.Unlock()
				http.Error(w, "session closed", 410)
				return
			}
			if s.writeClosed {
				s.mu.Unlock()
				http.Error(w, "session write closed", 409)
				return
			}
			changed := s.changed
			s.mu.Unlock()
			select {
			case <-changed:
			case <-timer.C:
				w.WriteHeader(204)
				return
			case <-r.Context().Done():
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			s.mu.Lock()
		}
		s.mu.Unlock()
		w.WriteHeader(200)
	case opRead:
		if ack > s.nextDown || ack < s.ackDown { // A stale concurrent ACK is harmless.
			if ack > s.nextDown {
				s.mu.Unlock()
				http.Error(w, "invalid acknowledgement", 400)
				return
			}
		} else {
			for i := s.ackDown; i < ack; i++ {
				delete(s.down, i)
			}
			s.ackDown = ack
			s.signal()
		}
		if seq < s.ackDown || seq-s.ackDown >= window {
			s.mu.Unlock()
			http.Error(w, "invalid receive window", 409)
			return
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		for {
			if b, ok := s.down[seq]; ok {
				if b.eof {
					s.mu.Unlock()
					w.WriteHeader(201)
					return
				}
				// Never perform network I/O while holding s.mu: a stalled HTTP/2
				// or HTTP/3 response stream would block upload(), download(),
				// revocation, and hub teardown. laneReply is pure in-memory.
				if lr, isLane := w.(*laneReply); isLane {
					lr.WriteHeader(200)
					_, _ = lr.Write(b.data)
					s.mu.Unlock()
					return
				}
				buf := hubReplyBuffers.Get().(*[chunkSize]byte)
				n := copy(buf[:], b.data)
				s.mu.Unlock()
				w.WriteHeader(200)
				_, _ = w.Write(buf[:n])
				clear(buf[:n])
				hubReplyBuffers.Put(buf)
				return
			}
			if s.closed.Load() {
				s.mu.Unlock()
				http.Error(w, "session closed", 410)
				return
			}
			changed := s.changed
			s.mu.Unlock()
			select {
			case <-changed:
			case <-timer.C:
				w.WriteHeader(204)
				return
			case <-r.Context().Done():
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			s.mu.Lock()
		}
	default:
		s.mu.Unlock()
	}
}
func (s *session) upload() {
	for {
		s.mu.Lock()
		var b block
		for {
			if s.closed.Load() {
				s.mu.Unlock()
				return
			}
			var ok bool
			b, ok = s.up[s.nextUp]
			if ok {
				break
			}
			changed := s.changed
			s.mu.Unlock()
			<-changed
			s.mu.Lock()
		}
		s.mu.Unlock()
		if b.eof {
			if tcp, ok := s.conn.(interface{ CloseWrite() error }); ok {
				if err := tcp.CloseWrite(); err != nil {
					s.stop(err)
					return
				}
			}
		} else {
			if _, err := io.Copy(s.conn, bytes.NewReader(b.data)); err != nil {
				s.stop(err)
				return
			}
		}
		s.mu.Lock()
		delete(s.up, s.nextUp)
		s.nextUp++
		if b.eof {
			s.writeClosed = true
		}
		s.signal()
		s.mu.Unlock()
		if b.eof {
			return
		}
	}
}
func (s *session) download() {
	for {
		s.mu.Lock()
		for !s.closed.Load() && s.nextDown-s.ackDown >= window {
			changed := s.changed
			s.mu.Unlock()
			<-changed
			s.mu.Lock()
		}
		if s.closed.Load() {
			s.mu.Unlock()
			return
		}
		slot := s.nextDown % window
		if s.receiveBuffers[slot] == nil {
			s.receiveBuffers[slot] = make([]byte, chunkSize)
		}
		buf := s.receiveBuffers[slot]
		s.mu.Unlock()
		n, err := s.conn.Read(buf)
		if n > 0 {
			s.mu.Lock()
			if s.closed.Load() {
				s.mu.Unlock()
				return
			}
			s.down[s.nextDown] = block{data: buf[:n]}
			s.nextDown++
			s.signal()
			s.mu.Unlock()
		}
		if err != nil {
			if err != io.EOF {
				s.stop(err)
				return
			}
			s.mu.Lock()
			if s.closed.Load() {
				s.mu.Unlock()
				return
			}
			s.down[s.nextDown] = block{eof: true}
			s.nextDown++
			s.signal()
			s.mu.Unlock()
			return
		}
	}
}
func (h *Hub) Close() error {
	h.mu.Lock()
	h.closed = true
	sessions := make([]*session, 0, len(h.sessions))
	for _, s := range h.sessions {
		sessions = append(sessions, s)
	}
	h.mu.Unlock()
	for _, s := range sessions {
		s.stop(net.ErrClosed)
	}
	return nil
}
