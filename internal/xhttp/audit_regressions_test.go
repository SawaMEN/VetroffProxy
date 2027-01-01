package xhttp

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type failingWriter struct {
	header http.Header
}

func (f *failingWriter) Header() http.Header {
	if f.header == nil {
		f.header = make(http.Header)
	}
	return f.header
}
func (f *failingWriter) WriteHeader(int) {}
func (f *failingWriter) Flush()          {}
func (f *failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("broken downstream writer")
}

func TestServeHTTPNoDeadlockOnWriteFailure(t *testing.T) {
	served := make(chan struct{})
	s := &Server{
		MaxSessions: 2,
		Authorized:  func(*http.Request) bool { return true },
		ServeConn: func(c net.Conn, _ *http.Request) {
			defer close(served)
			_, _ = c.Write([]byte("trigger-response-write-failure"))
			_, _ = io.Copy(io.Discard, c)
		},
	}

	// Open request body that never sends EOF on its own.
	bodyR, bodyW := io.Pipe()
	defer bodyW.Close()
	req := httptest.NewRequest(http.MethodPost, "https://node.example"+Path, bodyR)
	req.ProtoMajor = 2

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ServeHTTP(&failingWriter{}, req)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = bodyW.Close()
		t.Fatal("ServeHTTP deadlocked on response write failure with open request body")
	}
	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn leaked after write failure")
	}
}
