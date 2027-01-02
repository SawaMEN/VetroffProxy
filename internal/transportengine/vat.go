package transportengine

import (
	"errors"

	"github.com/SawaMEN/VetroffProxy/internal/browserprofile"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
)

// Resolve VAT using an existing verified H3/H2 pair. Only automatic selection
// may choose the portable pair when the build lacks native QUIC support.
func resolveVAT(cfg Config) (Plan, error) {
	if cfg.NeckoBundle != "" ||
		cfg.Engine == "necko" || (cfg.H3Fallback != "" && cfg.H3Fallback != "h2") {
		return Plan{}, errors.New("VAT requires native TLS, HTTP/3 and HTTP/2 recovery")
	}
	switch cfg.Engine {
	case "", "auto", "builtin", "mozilla":
	default:
		return Plan{}, errors.New("invalid VAT engine")
	}
	cfg.Transport, cfg.H3Fallback = "h3-connect", "h2"
	if cfg.Reality != nil || cfg.RealityFile != "" {
		// Keep the full native identity policy, including backend conflicts.
		plan, err := Resolve(cfg)
		if err != nil {
			return Plan{}, err
		}
		plan.Transport = "vat"
		return plan, nil
	}
	native := buildinfo.MozillaOnly || cfg.Engine == "mozilla" || cfg.TLSBackend == "nss" ||
		cfg.QUICBackend == "neqo" || browserprofile.IsFirefox(cfg.BrowserProfile)
	if native || (buildinfo.NSSAvailable && neqo.Available && cfg.TLSBackend != "go" && cfg.QUICBackend != "quic-go") {
		cfg.Engine = "mozilla"
	} else {
		if (cfg.TLSBackend != "" && cfg.TLSBackend != "auto" && cfg.TLSBackend != "go") ||
			(cfg.QUICBackend != "" && cfg.QUICBackend != "auto" && cfg.QUICBackend != "quic-go") {
			return Plan{}, errors.New("invalid VAT backend combination")
		}
		cfg.Engine, cfg.TLSBackend, cfg.QUICBackend = "builtin", "go", "quic-go"
	}
	plan, err := Resolve(cfg)
	if err != nil {
		return Plan{}, err
	}
	plan.Transport = "vat"
	return plan, nil
}
