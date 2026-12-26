package vetroff

import (
	"errors"
	"strconv"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/contract"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/stealth"
)

// ClientConfigFromLink validates the canonical vetroff:// share profile and
// translates every protocol setting to the embedded SDK. It never includes
// the original link or credentials in parse errors.
func ClientConfigFromLink(link string) (ClientConfig, error) {
	imported, err := profile.Decode(link)
	if err != nil {
		return ClientConfig{}, err
	}
	connectTimeout, err := time.ParseDuration(imported.ConnectTimeout)
	if err != nil {
		return ClientConfig{}, err
	}
	attemptTimeout, err := time.ParseDuration(imported.AttemptTimeout)
	if err != nil {
		return ClientConfig{}, err
	}
	timingJitter, err := stealth.ParseTimingJitter(imported.TimingJitter, imported.AdaptivePadding)
	if err != nil {
		return ClientConfig{}, err
	}
	pipeline := 0
	switch imported.Pipeline {
	case "4":
		pipeline = 4
	case "8":
		pipeline = 8
	}
	return ClientConfig{
		Reality: imported.Reality, BrowserProfile: imported.BrowserProfile,
		RequireProtocolNegotiation: imported.ProtocolPolicy == contract.ProtocolStrict,
		ServerURL:                  imported.Servers[0],
		FallbackServers:            append([]string(nil), imported.Servers[1:]...),
		Credentials:                Credentials{Username: imported.Username, Password: imported.Password},
		TLSBackend:                 imported.TLSBackend,
		Transport:                  imported.Transport,
		H3Fallback:                 imported.H3Fallback,
		ServerName:                 imported.SNI,
		SPKIPin:                    imported.PinSHA256,
		XHTTPPath:                  imported.XHTTPPath,
		XHTTPHost:                  imported.XHTTPHost,
		Balance:                    imported.Balance,
		Padding:                    imported.Padding,
		AdaptivePadding:            imported.AdaptivePadding,
		ProbeKey:                   imported.ProbeKey,
		AdaptiveFragmentation:      imported.AdaptiveFragmentation,
		TrafficShaping:             imported.TrafficShaping,
		TimingJitter:               timingJitter,
		Bond:                       imported.Bond,
		BondDiscover:               imported.Discover,
		BondPipeline:               pipeline,
		ConnectTimeout:             connectTimeout,
		FallbackAttemptTimeout:     attemptTimeout,
		// Legacy Bond links remain TCP-only unless the hub opted into UDP.
		EnableUDP:    !imported.Bond || imported.BondUDP,
		UDPStreaming: !imported.Bond || imported.BondUDP,
	}, nil
}

// NewClientFromLink is the host-side, in-process counterpart to
// vetroff client --link-file. No shell, local port or secret file is needed.
func NewClientFromLink(link string) (*Client, error) {
	config, err := ClientConfigFromLink(link)
	if err != nil {
		return nil, err
	}
	return NewClient(config)
}

// ClientConfigToLink exports portable settings, excluding local resources and callbacks.
func ClientConfigToLink(c ClientConfig) (string, error) {
	if err := c.applyVAT(); err != nil {
		return "", err
	}
	if c.CACertFile != "" || c.NodePinsFile != "" || c.RealityFile != "" && c.Reality != nil {
		return "", errors.New("conflicting or local trust settings cannot be exported")
	}
	if c.RealityFile != "" {
		var err error
		c.Reality, err = reality.ReadClientConfig(c.RealityFile)
		if err != nil {
			return "", reality.ErrConfig
		}
	}
	if c.Reality != nil && (c.NeckoBundle != "" || c.Engine != "" && c.Engine != "auto" && c.Engine != "mozilla" || c.QUICBackend == "quic-go") {
		return "", reality.ErrConfig
	}
	cfg := profile.Config{
		Servers: append([]string{c.ServerURL}, c.FallbackServers...), Username: c.Credentials.Username, Password: c.Credentials.Password,
		Reality: c.Reality, BrowserProfile: c.BrowserProfile, Transport: c.Transport, TLSBackend: c.TLSBackend, SNI: c.ServerName, PinSHA256: c.SPKIPin, XHTTPPath: c.XHTTPPath, XHTTPHost: c.XHTTPHost,
		Balance: c.Balance, Padding: c.Padding, AdaptivePadding: c.AdaptivePadding, ProbeKey: c.ProbeKey, AdaptiveFragmentation: c.AdaptiveFragmentation, TrafficShaping: c.TrafficShaping,
		TimingJitter: stealth.FormatTimingJitter(c.TimingJitter), Bond: c.Bond, BondUDP: c.Bond && c.EnableUDP, H3Fallback: c.H3Fallback, Discover: c.BondDiscover}
	if cfg.BrowserProfile == "none" {
		cfg.BrowserProfile = ""
	}
	if c.RequireProtocolNegotiation {
		cfg.ProtocolPolicy = contract.ProtocolStrict
	}
	if c.BondPipeline != 0 {
		cfg.Pipeline = strconv.Itoa(c.BondPipeline)
	}
	if c.ConnectTimeout != 0 {
		cfg.ConnectTimeout = c.ConnectTimeout.String()
	}
	if c.FallbackAttemptTimeout != 0 {
		cfg.AttemptTimeout = c.FallbackAttemptTimeout.String()
	}
	cfg.SelectVersion()
	return profile.Encode(cfg)
}

// LinkQRCodePNG renders a validated link for a trusted local display.
func LinkQRCodePNG(link string) ([]byte, error) { return profile.QRCodePNG(link) }

// ValidateClientConfig checks local policy and the selected build without dialing.
func ValidateClientConfig(cfg ClientConfig) error { _, err := newClient(cfg, true); return err }

// ValidateClientLink checks the portable syntax and the local runtime.
func ValidateClientLink(link string) error {
	cfg, err := ClientConfigFromLink(link)
	if err != nil {
		return err
	}
	return ValidateClientConfig(cfg)
}
