package androidsdk

import (
	"encoding/json"
	"strings"
	"testing"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
)

func TestCongestionAndroid(t *testing.T) {
	var profiles []vetroff.CongestionProfile
	if err := json.Unmarshal([]byte(CongestionProfilesJSON("ru")), &profiles); err != nil || len(profiles) != 22 || profiles[0].Name != "Авто" {
		t.Fatal("missing SDK catalogue", err)
	}
	tls := "auto"
	if !neqo.Available {
		tls = "go"
	}
	link, err := vetroff.ClientConfigToLink(vetroff.ClientConfig{TLSBackend: tls, ServerURL: "https://example.invalid", Transport: "h3-post", Credentials: vetroff.Credentials{Username: "sdk", Password: "secret-for-test"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewProtectedSessionWithCongestion(link, "auto", "newreno", nil); err == nil {
		t.Fatal("missing socket protection accepted")
	}
	s, err := NewSessionWithCongestion(link, "auto", "newreno")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	report := s.StatusJSON()
	if !strings.Contains(report, `"quic_congestion":"newreno"`) || strings.Contains(report, "secret-for-test") {
		t.Fatal("bad status")
	}
	if _, err := NewSessionWithCongestion(link, "", "brutal"); err == nil {
		t.Fatal("unsupported profile accepted")
	}
}
