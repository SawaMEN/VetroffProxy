package main

import (
	"encoding/json"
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
