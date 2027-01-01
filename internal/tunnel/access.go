package tunnel

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/access"
	"github.com/SawaMEN/VetroffProxy/internal/bond"
	"github.com/SawaMEN/VetroffProxy/internal/cluster"
	"github.com/SawaMEN/VetroffProxy/internal/stealth"
)

type innerCarrierKey struct{}

func withInnerCarrier(ctx context.Context) context.Context {
	return context.WithValue(ctx, innerCarrierKey{}, true)
}

func isInnerCarrier(ctx context.Context) bool {
	v, _ := ctx.Value(innerCarrierKey{}).(bool)
	return v
}

type verifiedProbeKey struct{}

type verifiedProbe struct {
	proof string
	stamp int64
}

func (s *Server) isCandidate(r *http.Request) bool {
	inner := isInnerCarrier(r.Context())
	if !inner && r.ProtoMajor == 2 && s.matchesXHTTP(r) {
		return true
	}
	if !inner && r.Method == http.MethodGet && r.ProtoMajor == 1 && r.TLS != nil && r.URL.Path == wsPath {
		return true
	}
	if r.ProtoMajor != 2 && r.ProtoMajor != 3 {
		return false
	}
	if s.Cluster != nil && r.Method == http.MethodGet && r.URL.Path == cluster.Path {
		return true
	}
	if s.Bond != nil && r.Method == http.MethodPost && r.URL.Path == bond.Path {
		return true
	}
	if s.BondRelayOnly {
		return false
	}
	if r.Method == http.MethodConnect {
		return true
	}
	if r.Method == http.MethodPost {
		if r.URL.Path == postPath || r.URL.Path == udpPath || r.URL.Path == udpStreamPath {
			return true
		}
	}
	return false
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.Access == nil {
		s.serveHTTP(w, r)
		return
	}
	if !s.isCandidate(r) {
		s.cover(w, r)
		return
	}
	// Hide managed-access denial differences from unauthenticated probes
	// before spending access/quota resources. Replay is checked after auth.
	if s.ProbeKey != "" && protocolRequest(r) {
		token, present, valid := protocolValue(r.Header, stealth.ProbeHeader)
		if !valid || !present {
			s.cover(w, r)
			return
		}
		stamp, ok := stealth.VerifyProbeProof(s.ProbeKey, token, time.Now())
		if !ok {
			s.cover(w, r)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), verifiedProbeKey{}, verifiedProbe{proof: token, stamp: stamp}))
	}
	ctx, done, err := s.Access.Begin(r)
	if err != nil {
		if errors.Is(err, access.ErrLimited) || errors.Is(err, access.ErrQuota) {
			http.Error(w, "access limit reached", http.StatusTooManyRequests)
		} else {
			s.cover(w, r)
		}
		return
	}
	defer done()
	r = r.WithContext(ctx)
	stop := context.AfterFunc(ctx, func() {
		if r.Body != nil {
			r.Body.Close()
		}
	})
	defer stop()
	s.serveHTTP(w, r)
}
func (s *Server) cover(w http.ResponseWriter, r *http.Request) {
	for key := range w.Header() {
		if strings.HasPrefix(strings.ToLower(key), "x-vetroff-") {
			delete(w.Header(), key)
		}
	}
	if s.Cover == nil {
		http.NotFound(w, r)
		return
	}
	if !s.acquireCover() {
		// All public and rejected requests share this response on overload.
		// The cover limit never consumes active authenticated tunnel slots.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "1")
		http.Error(w, "service temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	defer s.activeCoverRequests.Add(-1)
	public := r.Clone(r.Context())
	for key := range public.Header {
		// Do not forward any Vetroff wire metadata (or credentials) to a
		// custom cover handler. Compare actual keys to handle noncanonical maps.
		if strings.EqualFold(key, "Proxy-Authorization") ||
			strings.HasPrefix(strings.ToLower(key), "x-vetroff-") {
			delete(public.Header, key)
		}
	}
	s.Cover.ServeHTTP(w, public)
}
