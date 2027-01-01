package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
)

func congestionFlags(fs *flag.FlagSet) (*string, *string) {
	return fs.String("tcp-congestion", "auto", i18n.Text("TCP sender profile for HTTPS (see vetroff congestion)")),
		fs.String("quic-congestion", "auto", i18n.Text("QUIC sender profile for HTTP/3 over UDP (see vetroff congestion)"))
}

// Only fixed, allowlisted errors may enter diagnostics. Wrapped errors
// can include credentials, certificate paths or a raw flag value.
func congestionFailure(err error) (reason, message string) {
	if err == nil {
		return "", ""
	}
	for _, issue := range []struct {
		cause error
		code  string
	}{
		{congestion.ErrRate, "invalid_brutal_rate"},
		{congestion.ErrTCP, "unknown_tcp_profile"},
		{congestion.ErrUnavailable, "tcp_profile_unavailable"},
		{congestion.ErrQUIC, "unsupported_quic_profile"},
		{congestion.ErrNoQUIC, "quic_transport_required"},
		{congestion.ErrNoTCP, "tcp_transport_required"},
		{congestion.ErrManaged, "managed_congestion"},
	} {
		if errors.Is(err, issue.cause) {
			return issue.code, i18n.Text(issue.cause.Error())
		}
	}
	return "", ""
}

func printCongestion(out io.Writer, asJSON bool) error {
	profiles := congestion.Profiles(i18n.Language(), buildinfo.Current().QUICBackends)
	if asJSON {
		return json.NewEncoder(out).Encode(profiles)
	}
	var b strings.Builder
	for _, p := range profiles {
		if p.ID == "auto" {
			heading := "TCP congestion control"
			if p.Transport == "quic" {
				heading = "UDP congestion control (QUIC)"
				b.WriteByte('\n')
			}
			fmt.Fprintln(&b, i18n.Text(heading))
		}
		id := p.ID
		if p.RequiresMbps {
			id += ":<Mbps>"
		}
		fmt.Fprintf(&b, "\n  %s  [%s]", p.Name, id)
		if len(p.Backends) > 0 {
			fmt.Fprint(&b, "  ", strings.Join(p.Backends, " / "))
		}
		if !p.Available {
			fmt.Fprint(&b, "  · ", i18n.Text("unavailable"))
		}
		fmt.Fprintf(&b, "\n    %s\n    %s\n", p.Description, p.Recommendation)
	}
	_, err := io.WriteString(out, b.String())
	return err
}
