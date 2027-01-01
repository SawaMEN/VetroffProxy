//go:build !mozilla

package quicsender

import (
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/quicsender/common"
	cc "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// Vegas uses the estimated number of queued packets instead of waiting for
// loss. One window adjustment per RTT, plus normal loss and timeout recovery.
type vegas struct {
	rtt            cc.RTTStatsProvider
	pacer          *common.Pacer
	mtu, window    cc.ByteCount
	slow, recovery bool
	nextRound      monotime.Time
}

func newVegas(mtu cc.ByteCount) *vegas {
	v := &vegas{mtu: mtu, window: 10 * mtu, slow: true}
	v.pacer = common.NewPacer(func() cc.ByteCount {
		rtt := v.rtt.SmoothedRTT()
		if rtt <= 0 {
			rtt = 100 * time.Millisecond
		}
		return max(1000, cc.ByteCount(1.2*float64(v.window)/rtt.Seconds()))
	})
	v.pacer.SetMaxDatagramSize(mtu)
	return v
}
func (v *vegas) SetRTTStatsProvider(r cc.RTTStatsProvider) { v.rtt = r }
func (v *vegas) TimeUntilSend(cc.ByteCount) monotime.Time  { return v.pacer.TimeUntilSend() }
func (v *vegas) HasPacingBudget(now monotime.Time) bool    { return v.pacer.Budget(now) >= v.mtu }
func (v *vegas) OnPacketSent(now monotime.Time, _ cc.ByteCount, _ cc.PacketNumber, n cc.ByteCount, _ bool) {
	v.pacer.SentPacket(now, n)
}
func (v *vegas) CanSend(flight cc.ByteCount) bool { return flight < v.window }
func (v *vegas) MaybeExitSlowStart()              {}
func (v *vegas) OnPacketAcked(_ cc.PacketNumber, n, flight cc.ByteCount, now monotime.Time) {
	srtt, base := v.rtt.SmoothedRTT(), v.rtt.MinRTT()
	if srtt <= 0 || base <= 0 {
		return
	}
	queued := float64(v.window) / float64(v.mtu) * (1 - float64(base)/float64(srtt))
	if queued > 2 {
		v.slow = false
	}
	round := now >= v.nextRound
	if round {
		v.nextRound = now.Add(srtt)
		v.recovery = false
	}
	switch {
	case v.recovery:
		return
	case v.slow && flight*2 >= v.window:
		v.window += n
	case round && queued < 2 && flight*2 >= v.window:
		v.window += v.mtu
	case round && queued > 4:
		v.window -= v.mtu
	}
	v.window = min(32<<20, max(v.window, 4*v.mtu))
}
func (v *vegas) OnCongestionEvent(_ cc.PacketNumber, _, _ cc.ByteCount) {
	if v.recovery {
		return
	}
	v.recovery = true
	v.slow = false
	v.window = max(v.window/2, 4*v.mtu)
	v.nextRound = monotime.Now().Add(v.rtt.SmoothedRTT())
}
func (v *vegas) OnRetransmissionTimeout(retransmitted bool) {
	if retransmitted {
		v.window = 4 * v.mtu
		v.slow = true
		v.recovery = false
	}
}
func (v *vegas) SetMaxDatagramSize(size cc.ByteCount) {
	v.mtu = size
	v.window = max(v.window, 4*size)
	v.pacer.SetMaxDatagramSize(size)
}
func (v *vegas) InSlowStart() bool                 { return v.slow }
func (v *vegas) InRecovery() bool                  { return v.recovery }
func (v *vegas) GetCongestionWindow() cc.ByteCount { return v.window }
