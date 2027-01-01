package bond

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type blockingResponseWriter struct {
	header  http.Header
	status  int
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingResponseWriter) Header() http.Header {
	if b.header == nil {
		b.header = make(http.Header)
	}
	return b.header
}
func (b *blockingResponseWriter) WriteHeader(code int) {
	b.status = code
}
func (b *blockingResponseWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return len(p), nil
}

func buildFrame(op byte, token []byte, seq, ack uint64, payload []byte) []byte {
	buf := make([]byte, headerSize+len(payload))
	buf[0] = op
	copy(buf[1:33], token)
	binary.BigEndian.PutUint64(buf[33:41], seq)
	binary.BigEndian.PutUint64(buf[41:49], ack)
	copy(buf[headerSize:], payload)
	return buf
}

func freshToken(tag byte) []byte {
	token := make([]byte, 32)
	binary.BigEndian.PutUint64(token[0:8], uint64(time.Now().Unix()))
	token[31] = tag
	return token
}

func TestHubOpReadWriteDoesNotBlockClose(t *testing.T) {
	peerA, peerB := net.Pipe()
	defer peerB.Close()
	hub := &Hub{
		MaxSessions: 4,
		Dial: func(ctx context.Context, target string) (net.Conn, error) {
			return peerA, nil
		},
	}
	defer hub.Close()

	token := freshToken(0x42)
	openReq := httptest.NewRequest(http.MethodPost, "https://hub.example"+Path, bytes.NewReader(buildFrame(opOpen, token, 0, 0, []byte("example.org:443"))))
	openRec := httptest.NewRecorder()
	hub.ServeHTTP(openRec, openReq)
	if openRec.Code != http.StatusOK {
		t.Fatalf("opOpen status %d", openRec.Code)
	}
	hubID := hex.EncodeToString(hub.identity[:])

	// Send payload from target so opRead has data ready to write immediately.
	go func() {
		_, _ = peerB.Write([]byte("hello-from-target"))
	}()

	bw := &blockingResponseWriter{started: make(chan struct{}), release: make(chan struct{})}
	readReq := httptest.NewRequest(http.MethodPost, "https://hub.example"+Path, bytes.NewReader(buildFrame(opRead, token, 0, 0, nil)))
	readReq.Header.Set("X-Vetroff-Bond-Hub", hubID)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		hub.ServeHTTP(bw, readReq)
	}()

	select {
	case <-bw.started:
	case <-time.After(2 * time.Second):
		t.Fatal("opRead never reached ResponseWriter.Write")
	}

	// Hub.Close must not deadlock while opRead is blocked in network Write.
	closed := make(chan struct{})
	go func() {
		hub.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		close(bw.release)
		t.Fatal("Hub.Close deadlocked behind blocked opRead ResponseWriter.Write")
	}
	close(bw.release)
	<-readDone
}

func TestHubRejectsWritesAfterFinAndTombstoneCannotBePinned(t *testing.T) {
	peerA, peerB := net.Pipe()
	defer peerB.Close()
	hub := &Hub{
		MaxSessions: 4,
		Dial: func(ctx context.Context, target string) (net.Conn, error) {
			return peerA, nil
		},
	}
	defer hub.Close()

	token := freshToken(0x77)
	send := func(op byte, seq uint64, payload []byte) int {
		req := httptest.NewRequest(http.MethodPost, "https://hub.example"+Path, bytes.NewReader(buildFrame(op, token, seq, 0, payload)))
		if op != opOpen {
			req.Header.Set("X-Vetroff-Bond-Hub", hex.EncodeToString(hub.identity[:]))
		}
		rec := httptest.NewRecorder()
		hub.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := send(opOpen, 0, []byte("example.org:443")); code != http.StatusOK {
		t.Fatalf("opOpen status %d", code)
	}
	if code := send(opFin, 0, nil); code != http.StatusOK {
		t.Fatalf("opFin status %d", code)
	}
	if code := send(opWrite, 1, []byte("after-fin")); code != http.StatusConflict {
		t.Fatalf("opWrite past opFin got %d, want 409", code)
	}
	if code := send(opClose, 0, nil); code != http.StatusOK {
		t.Fatalf("opClose status %d", code)
	}

	// Verify repeated probes cannot extend tombstoneUntil.
	hub.mu.Lock()
	s := hub.sessions[hex.EncodeToString(token)]
	hub.mu.Unlock()
	if s == nil {
		t.Fatal("expected tombstone entry after close")
	}
	deadlineBefore := s.tombstoneUntil.Load()
	touchedBefore := s.touched.Load()
	time.Sleep(15 * time.Millisecond)
	if code := send(opWrite, 0, []byte("probe")); code != http.StatusGone {
		t.Fatalf("write to closed tombstone got %d, want 410", code)
	}
	if s.tombstoneUntil.Load() != deadlineBefore || s.touched.Load() != touchedBefore {
		t.Fatal("closed tombstone timestamp was extended by probe")
	}
}
