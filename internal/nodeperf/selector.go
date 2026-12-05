package nodeperf

import (
	"math"
	"time"
)

// Candidate is a trusted, explicitly configured HTTPS origin. Select never
// adds endpoints or changes identity verification and authorization policy.
type Candidate struct {
	Origin  string
	Active  int
	RetryAt time.Time
	Tried   bool
}

// SelectionState is guarded by the caller's endpoint scheduler lock.
// Preferred is deliberately separate from the failover-mode preferred index.
type SelectionState struct {
	Preferred string
	Since     time.Time
	Decisions uint64
}

const (
	minSuccessfulSamples = 3
	qualityMaxAge        = 2 * time.Minute
	minimumDwell         = 30 * time.Second
	explorationPeriod    = 6
)

type scoredNode struct {
	index int
	score float64
}

// Select chooses a NEW stream's ingress only. It never moves an existing
// stream, retries application bytes, or sends background probes.
// Every sixth decision can explore an under-sampled trusted origin.
// Established preference changes only for a >=20% and >=12ms improvement
// after 30 seconds, or immediately when the preferred route is unavailable.
func Select(candidates []Candidate, measurements []Snapshot, state SelectionState, now time.Time) (int, SelectionState) {
	// Track the best measured candidate and earliest cooldown in one pass.
	// The usual eight-origin profile fits the stack scratch space; larger
	// callers retain the same behavior through append's normal growth.
	var scratch [8]int
	unknown := scratch[:0]
	earliest := -1
	best, preferred := scoredNode{index: -1}, scoredNode{index: -1}
	for i, node := range candidates {
		if node.Tried {
			continue
		}
		if earliest < 0 || node.RetryAt.Before(candidates[earliest].RetryAt) ||
			(node.RetryAt.Equal(candidates[earliest].RetryAt) && node.Active < candidates[earliest].Active) {
			earliest = i
		}
		if now.Before(node.RetryAt) {
			continue
		}
		metric := measurementFor(measurements, node.Origin)
		if !usableQuality(metric, now) {
			unknown = append(unknown, i)
			continue
		}
		score := metric.RequestLatencyMS + 1.5*metric.JitterMS + 4*metric.RecentFailurePct + 3*float64(max(0, node.Active))
		entry := scoredNode{index: i, score: score}
		if best.index < 0 || score < best.score {
			best = entry
		}
		if node.Origin == state.Preferred {
			preferred = entry
		}
	}
	if earliest < 0 {
		return -1, state
	}
	state.Decisions++
	if best.index < 0 {
		if len(unknown) == 0 {
			// All remaining configured nodes are cooling down.
			return earliest, state
		}
		// Cold start: distribute real streams without additional probes.
		return chooseUnknown(candidates, measurements, unknown, state.Decisions), state
	}
	chosen := best
	if preferred.index >= 0 && preferred.index != best.index {
		margin := math.Max(12, preferred.score*0.20)
		if now.Sub(state.Since) < minimumDwell || preferred.score-best.score < margin {
			chosen = preferred
		}
	}
	if state.Preferred != candidates[chosen.index].Origin {
		state.Preferred = candidates[chosen.index].Origin
		state.Since = now
	}
	if len(unknown) > 0 && state.Decisions%explorationPeriod == 0 {
		// Exploration must not replace the stable preferred node. A failed
		// exploratory attempt follows the existing bounded fallback rules.
		return chooseUnknown(candidates, measurements, unknown, state.Decisions), state
	}
	return chosen.index, state
}

func usableQuality(s Snapshot, now time.Time) bool {
	return s.SuccessfulResponses >= minSuccessfulSamples &&
		!s.LastSuccess.IsZero() && !now.Before(s.LastSuccess) &&
		now.Sub(s.LastSuccess) <= qualityMaxAge &&
		s.RequestLatencyMS > 0 && !math.IsNaN(s.RequestLatencyMS) &&
		!math.IsInf(s.RequestLatencyMS, 0) &&
		!math.IsNaN(s.JitterMS) && !math.IsInf(s.JitterMS, 0) &&
		s.JitterMS >= 0 && s.RecentFailurePct >= 0 && s.RecentFailurePct <= 100
}

// The monitor holds at most 32 origins. A bounded reverse scan avoids a map
// allocation and preserves the previous last-measurement-wins semantics.
func measurementFor(measurements []Snapshot, origin string) Snapshot {
	for i := len(measurements) - 1; i >= 0; i-- {
		if measurements[i].Origin == origin {
			return measurements[i]
		}
	}
	return Snapshot{}
}

func chooseUnknown(candidates []Candidate, measurements []Snapshot, indices []int, counter uint64) int {
	if len(indices) == 0 {
		return -1
	}
	start := int((counter - 1) % uint64(len(indices)))
	chosen := indices[start]
	weight := func(i int) float64 {
		measure := measurementFor(measurements, candidates[i].Origin)
		// Prefer less-sampled origins, but avoid hammering an origin with
		// repeated failures. Active streams provide a tie-break/penalty.
		return float64(measure.Samples) + 0.10*measure.RecentFailurePct +
			float64(max(0, candidates[i].Active))
	}
	bestWeight := weight(chosen)
	for offset := 1; offset < len(indices); offset++ {
		i := indices[(start+offset)%len(indices)]
		if value := weight(i); value < bestWeight {
			chosen, bestWeight = i, value
		}
	}
	return chosen
}
