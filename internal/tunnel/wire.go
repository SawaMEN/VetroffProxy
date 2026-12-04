package tunnel

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/stealth"
)

const protocolVersionHeader = "X-Vetroff-Version"
const protocolRequireHeader = "X-Vetroff-Require"
const protocolCapabilitiesHeader = "X-Vetroff-Capabilities"

// ErrProtocolNegotiation is terminal: never retry without version/capabilities.
var ErrProtocolNegotiation = errors.New("Vetroff protocol negotiation failed")

// protocolValue checks actual keys as SDK hosts may use noncanonical maps.
func protocolValue(h http.Header, name string) (string, bool, bool) {
	value, found := "", false
	for key, values := range h {
		if !strings.EqualFold(key, name) {
			continue
		}
		if found || len(values) != 1 {
			return "", true, false
		}
		value, found = values[0], true
	}
	return value, found, true
}

func protocolTokens(value string) ([]string, bool) {
	if len(value) == 0 || len(value) > 256 {
		return nil, false
	}
	tokens := strings.Split(value, ",")
	if len(tokens) > 8 {
		return nil, false
	}
	for i, token := range tokens {
		token = strings.Trim(token, " \t")
		if token == "" || len(token) > 32 || slices.Contains(tokens[:i], token) {
			return nil, false
		}
		for j := 0; j < len(token); j++ {
			b := token[j]
			if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' {
				return nil, false
			}
		}
		tokens[i] = token
	}
	return tokens, true
}

// Negotiation belongs to each inner TCP/UDP request, never the WSS/XHTTP
// envelope or cluster/bond RPCs. Authentication and managed access run first.
func protocolRequest(r *http.Request) bool {
	if r.ProtoMajor != 2 && r.ProtoMajor != 3 {
		return false
	}
	return r.Method == http.MethodConnect || (r.Method == http.MethodPost &&
		(r.URL.Path == postPath || r.URL.Path == udpPath || r.URL.Path == udpStreamPath))
}

func (s *Server) acceptProtocol(w http.ResponseWriter, r *http.Request) bool {
	version, present, valid := protocolValue(r.Header, protocolVersionHeader)
	required, hasRequired, validRequired := protocolValue(r.Header, protocolRequireHeader)
	if !valid || !validRequired || (hasRequired && !present) {
		http.Error(w, "invalid protocol negotiation", http.StatusBadRequest)
		return false
	}
	if !present {
		if s.RequireProtocolNegotiation {
			http.Error(w, "protocol negotiation required", http.StatusUpgradeRequired)
			return false
		}
		return true // Explicit builtin deployment policy; no negotiated guarantee.
	}
	if version != buildinfo.ProtocolDraft {
		http.Error(w, "unsupported protocol version", http.StatusUpgradeRequired)
		return false
	}
	var tokens []string
	if hasRequired {
		var ok bool
		tokens, ok = protocolTokens(required)
		if !ok {
			http.Error(w, "invalid protocol capabilities", http.StatusBadRequest)
			return false
		}
	}
	var storage [5]string
	capabilities := storage[:0]
	if !s.BondRelayOnly {
		capabilities = append(capabilities, "tcp")
		if s.EnableUDP {
			capabilities = append(capabilities, "udp-v1", "udp-stream-v2")
		}
		if s.Padding {
			capabilities = append(capabilities, "padding-initial-v1")
		}
		if s.AdaptivePadding {
			capabilities = append(capabilities, "padding-adaptive-v1")
		}
	}
	for _, token := range tokens {
		if !slices.Contains(capabilities, token) {
			http.Error(w, "unsupported protocol capability", http.StatusBadRequest)
			return false
		}
	}
	w.Header().Set(protocolVersionHeader, buildinfo.ProtocolDraft)
	if len(capabilities) > 0 {
		w.Header().Set(protocolCapabilitiesHeader, strings.Join(capabilities, ","))
	}
	return true
}

func (c *Client) requestProtocol(r *http.Request, capability string) error {
	if c.ProbeKey != "" {
		proof, err := stealth.NewProbeProof(c.ProbeKey)
		if err != nil {
			return err
		}
		r.Header.Set(stealth.ProbeHeader, proof)
	}
	if !c.RequireProtocolNegotiation {
		return nil
	}
	r.Header.Set(protocolVersionHeader, buildinfo.ProtocolDraft)
	if capability == "tcp" {
		switch c.paddingMode() {
		case paddingVersion:
			capability += ",padding-initial-v1"
		case adaptivePaddingVersion:
			capability += ",padding-adaptive-v1"
		}
	}
	r.Header.Set(protocolRequireHeader, capability)
	return nil
}

// Require a signed acknowledgement from a peer that knows the probe key;
// a legacy server must never be silently accepted by an opted-in client.
func (c *Client) verifyProbeConfirmation(req *http.Request, resp *http.Response) error {
	if c.ProbeKey == "" {
		return nil
	}
	value, present, valid := protocolValue(resp.Header, stealth.ProbeAcceptedHeader)
	if !present || !valid || !stealth.VerifyProbeConfirmation(c.ProbeKey, req.Header.Get(stealth.ProbeHeader), value) {
		return ErrProtocolNegotiation
	}
	return nil
}

func (c *Client) verifyProtocol(r *http.Response, capability string) error {
	if !c.RequireProtocolNegotiation {
		return nil
	}
	version, present, valid := protocolValue(r.Header, protocolVersionHeader)
	if !valid || !present || version != buildinfo.ProtocolDraft {
		return ErrProtocolNegotiation
	}
	value, present, valid := protocolValue(r.Header, protocolCapabilitiesHeader)
	if !valid || !present {
		return ErrProtocolNegotiation
	}
	tokens, valid := protocolTokens(value)
	if !valid {
		return ErrProtocolNegotiation
	}
	if !slices.Contains(tokens, capability) || (capability == "tcp" && c.Padding && !slices.Contains(tokens, "padding-initial-v1")) ||
		(capability == "tcp" && c.AdaptivePadding && !slices.Contains(tokens, "padding-adaptive-v1")) {
		return ErrProtocolNegotiation
	}
	return nil
}
