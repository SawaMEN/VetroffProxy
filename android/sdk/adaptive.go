package androidsdk

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/contract"
	"github.com/SawaMEN/VetroffProxy/internal/enginestatus"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
)

// AdaptiveSessions selects a carrier only when creating a new SDK session.
// It owns no running client and never retries a request or sends a probe.
// The host must stop the previous session before requesting another one.
type AdaptiveSessions struct {
	mu      sync.Mutex
	digest  [32]byte
	modes   [2]string
	quality [2]sessionQuality
	active  bool
	blocked bool
	epoch   uint64
	chosen  int
}

type sessionQuality struct {
	at      time.Time
	samples uint64
	score   float64
}

// NewAdaptiveSessions requires explicit opt-in to a second carrier, the same
// HTTP request family, strict peer negotiation and the same Go TLS backend.
// The profile, credentials, identity policy and UDP capabilities are unchanged.
func NewAdaptiveSessions(link, alternateTransport string) (*AdaptiveSessions, error) {
	p, err := profile.Decode(link)
	if err != nil {
		return nil, err
	}
	if p.ProtocolPolicy != contract.ProtocolStrict || p.TLSBackend != "go" || p.Bond ||
		!compatibleCarriers(p.Transport, alternateTransport) {
		return nil, errors.New("adaptive sessions require strict Go TLS and an explicit matching H2/H3 carrier")
	}
	return &AdaptiveSessions{
		digest: sha256.Sum256([]byte(link)),
		modes:  [2]string{p.Transport, alternateTransport},
	}, nil
}

func compatibleCarriers(a, b string) bool {
	switch a {
	case "h2-connect":
		return b == "h3-connect"
	case "h3-connect":
		return b == "h2-connect"
	case "h2-post":
		return b == "h3-post"
	case "h3-post":
		return b == "h2-post"
	default:
		return false
	}
}

// StatusJSON returns local selection diagnostics without the original link,
// digest, server addresses or credentials. Scores are setup metrics, not RTT.
func (a *AdaptiveSessions) StatusJSON() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	type carrier struct {
		Transport string  `json:"transport"`
		Samples   uint64  `json:"samples"`
		Score     float64 `json:"score"`
		Fresh     bool    `json:"fresh"`
	}
	var candidates [2]carrier
	for i, q := range a.quality {
		candidates[i] = carrier{
			Transport: a.modes[i], Samples: q.samples,
			Score: q.score, Fresh: freshQuality(q, now),
		}
	}
	state := "idle"
	switch {
	case a.blocked:
		state = "blocked"
	case a.active:
		state = "active"
	case a.modes[0] == "":
		state = "unconfigured"
	}
	data, err := json.Marshal(struct {
		State        string     `json:"state"`
		LastSelected string     `json:"last_selected"`
		NetworkEpoch uint64     `json:"network_epoch"`
		Candidates   [2]carrier `json:"candidates"`
	}{state, a.modes[a.chosen], a.epoch, candidates})
	if err != nil {
		return "{}"
	}
	return string(data)
}

func freshQuality(q sessionQuality, now time.Time) bool {
	return q.samples >= 3 && !now.Before(q.at) && now.Sub(q.at) <= 2*time.Minute
}

// choose uses only observations of completed SDK sessions. The fixed two-slot
// history expires after two minutes. Prefer the configured carrier on cold
// start, and require a 20% improvement to change a measured preference.
func (a *AdaptiveSessions) choose(now time.Time) int {
	current, other := a.chosen, 1-a.chosen
	c, o := a.quality[current], a.quality[other]
	if !freshQuality(c, now) {
		if freshQuality(o, now) {
			return other
		}
		return 0
	}
	if !freshQuality(o, now) {
		// Obtain actual observations on the explicitly authorized alternative
		// on a future session, not by opening extra connections.
		return other
	}
	if o.score < c.score*0.8 {
		return other
	}
	return current
}

// NewSession creates one selected carrier with unchanged peer policy. It
// does not start SOCKS automatically. Construction errors are returned as-is,
// without trying the alternate carrier.
func (a *AdaptiveSessions) NewSession(link string) (*Session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active || a.blocked || a.modes[0] == "" || len(link) > profile.MaxLinkBytes ||
		sha256.Sum256([]byte(link)) != a.digest {
		return nil, errors.New("adaptive session unavailable or profile changed")
	}
	cfg, err := vetroff.ClientConfigFromLink(link)
	if err != nil {
		return nil, err
	}
	selected := a.choose(time.Now())
	cfg.Transport = a.modes[selected]
	if cfg.Transport == "h2-connect" || cfg.Transport == "h2-post" {
		cfg.H3Fallback = ""
		cfg.QUICHandshakeTimeout = 0
	}
	client, err := vetroff.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	a.chosen = selected
	a.active = true
	epoch := a.epoch
	return &Session{
		client: client,
		onStopped: func(snapshot vetroff.ClientSnapshot) {
			a.finish(selected, epoch, snapshot.Transport.Operations, time.Now())
		},
	}, nil
}

// NetworkChanged discards quality history. A host should also notify the
// current SDK session of the confirmed OS network change, if it has one.
// This cannot clear a terminal trust or negotiation failure.
func (a *AdaptiveSessions) NetworkChanged() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.epoch++
	a.quality = [2]sessionQuality{}
	a.chosen = 0
}

func terminalFailure(f enginestatus.Failures) bool {
	// Only trust and protocol negotiation failures permanently block adaptive
	// switching. Destination-level HTTP 502 (Peer) or transient 503/429
	// (Limited) from a dead website must not permanently brick the factory.
	return f.Trust != 0 || f.Protocol != 0
}

func (a *AdaptiveSessions) finish(index int, epoch uint64, ops enginestatus.Operations, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.active = false
	for _, s := range []enginestatus.OperationStats{ops.TCP, ops.UDPExchange, ops.UDPStream} {
		if terminalFailure(s.Failures) {
			// A new, explicitly approved factory is required after terminal
			// errors. Switching carriers is never a way to retry rejected data.
			a.blocked = true
			return
		}
	}
	if epoch != a.epoch {
		return
	}
	s := ops.TCP
	failed := s.Failures.Timeout + s.Failures.Network
	n := s.Succeeded + failed
	if n < 3 {
		return
	}
	// TotalDuration includes canceled/other calls, so use the failure
	// proportion and the completed-operation mean only when uncontaminated.
	// These are setup statistics, not RTT, throughput or packet loss.
	if s.Failures.Canceled != 0 || s.Failures.Capacity != 0 || s.Failures.NoReply != 0 {
		return
	}
	score := float64(s.TotalDurationUS)/float64(n)/1000 + 500*float64(failed)/float64(n)
	a.quality[index] = sessionQuality{at: now, samples: n, score: max(1, score)}
}
