//go:build !mozilla

// Package quicsender installs one controller per connection, before HTTP/3
// requests can be issued. The transport validates selections before dialing.
package quicsender

import (
	"strconv"
	"strings"

	"github.com/SawaMEN/VetroffProxy/internal/quicsender/bbr"
	"github.com/SawaMEN/VetroffProxy/internal/quicsender/brutal"
	"github.com/apernet/quic-go"
)

func Apply(conn *quic.Conn, id string) {
	name, raw, _ := strings.Cut(id, ":")
	switch name {
	case "vegas":
		conn.SetCongestionControl(newVegas(conn.InitialPacketSize()))
	case "bbr", "bbr-conservative", "bbr-aggressive":
		profile := bbr.ProfileStandard
		if name == "bbr-conservative" {
			profile = bbr.ProfileConservative
		}
		if name == "bbr-aggressive" {
			profile = bbr.ProfileAggressive
		}
		size := min(conn.InitialPacketSize(), bbr.GetInitialPacketSize(conn.RemoteAddr()))
		conn.SetCongestionControl(bbr.NewBbrSender(bbr.DefaultClock{}, size, profile))
	case "brutal", "brutal-fixed":
		mbps, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || mbps < 1 || mbps > 10000 {
			return
		} // validated by congestion.ValidateQUIC
		sender := brutal.NewBrutalSender(mbps*125000, name == "brutal-fixed")
		sender.SetMaxDatagramSize(conn.InitialPacketSize())
		conn.SetCongestionControl(sender)
	}
}
