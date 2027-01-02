// Package bootstrap creates private, reviewable local configuration bundles.
// It does not install software, modify system trust, DNS or firewall settings.
package bootstrap

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/authheader"
	"github.com/SawaMEN/VetroffProxy/internal/cluster"
	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/contract"
	"github.com/SawaMEN/VetroffProxy/internal/egress"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
	"github.com/SawaMEN/VetroffProxy/internal/safejson"
	"github.com/SawaMEN/VetroffProxy/internal/stealth"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
)

type ServerConfig struct {
	TCPCongestion         string                  `json:"tcp_congestion,omitempty"`
	QUICCongestion        string                  `json:"quic_congestion,omitempty"`
	EgressProxy           string                  `json:"egress_proxy,omitempty"`
	EgressDNS             string                  `json:"egress_dns,omitempty"`
	ProtocolPolicy        contract.ProtocolPolicy `json:"protocol_policy,omitempty"`
	UsersFile             string                  `json:"users_file,omitempty"`
	UsersState            string                  `json:"users_state,omitempty"`
	XHTTPPath             string                  `json:"xhttp_path,omitempty"`
	XHTTPHost             string                  `json:"xhttp_host,omitempty"`
	Version               int                     `json:"v"`
	H3Listen              string                  `json:"h3_listen,omitempty"`
	EnableUDP             bool                    `json:"enable_udp,omitempty"`
	Padding               bool                    `json:"padding,omitempty"`
	AllowPrivate          bool                    `json:"allow_private,omitempty"`
	AdaptivePadding       bool                    `json:"adaptive_padding,omitempty"`
	ProbeKey              string                  `json:"probe_key,omitempty"`
	AdaptiveFragmentation bool                    `json:"adaptive_fragmentation,omitempty"`
	TrafficShaping        bool                    `json:"traffic_shaping,omitempty"`
	TimingJitter          string                  `json:"timing_jitter,omitempty"`
	Listen                string                  `json:"listen"`
	Certificate           string                  `json:"cert"`
	PrivateKey            string                  `json:"key"`
	Username              string                  `json:"username"`
	Password              string                  `json:"password"`
	WebRoot               string                  `json:"web_root,omitempty"`
	ClusterFile           string                  `json:"cluster_file,omitempty"`
	BondHub               bool                    `json:"bond_hub,omitempty"`
	BondUpstream          string                  `json:"bond_upstream,omitempty"`
	BondCA                string                  `json:"bond_ca,omitempty"`
	BondSNI               string                  `json:"bond_sni,omitempty"`
	BondPin               string                  `json:"bond_pin_sha256,omitempty"`
	MaxTunnels            int                     `json:"max_tunnels"`
	MaxConnections        int                     `json:"max_connections"`
}
type Options struct {
	VATStatic                                                                                       bool
	TCPCongestion, QUICCongestion                                                                   string
	AutoCertificate                                                                                 bool
	ProtocolPolicy                                                                                  contract.ProtocolPolicy
	Server, Certificate, PrivateKey, Output, SNI, CACertFile, JoinLinkFile, UpstreamCAFile, WebRoot string
	TLSBackend, Transport, XHTTPPath, XHTTPHost                                                     string
	EnableUDP, Padding, AdaptivePadding, AdaptiveFragmentation, TrafficShaping                      bool
	ProbeGuard                                                                                      bool
	TimingJitter                                                                                    time.Duration
}

var ErrConfig = errors.New("invalid server configuration")
var ErrSetup = errors.New("setup failed; verify certificates, names and output directory")

func validCredentials(c ServerConfig) bool {
	if c.UsersFile != "" || c.UsersState != "" {
		return c.UsersFile != "" && c.UsersState != "" && c.Username == "" && c.Password == ""
	}
	return authheader.ValidCredentials(c.Username, c.Password)
}

// ValidateCongestion checks only the local server. Client choices are
// independent, and are never taken from an untrusted connection link.
func ValidateCongestion(tcp, quic string, h3 bool) error {
	if err := congestion.ValidateTCP(tcp); err != nil {
		return err
	}
	if congestion.Canonical(quic) != "" && !h3 {
		return congestion.ErrNoQUIC
	}
	backend := "quic-go"
	if neqo.Available {
		backend = "neqo"
	}
	return congestion.ValidateQUIC(quic, backend)
}

func ReadServer(path string) (ServerConfig, error) {
	var c ServerConfig
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return c, ErrConfig
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return c, ErrConfig
	}
	f, err := os.Open(path)
	if err != nil {
		return c, ErrConfig
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return c, ErrConfig
	}
	if safejson.Decode(f, 32<<10, &c) != nil || c.Version != 1 || c.Certificate == "" || c.PrivateKey == "" || !validCredentials(c) || c.MaxTunnels < 1 || c.MaxTunnels > 65536 || c.MaxConnections < 1 || c.MaxConnections > 65536 {
		return ServerConfig{}, ErrConfig
	}
	if err := ValidateCongestion(c.TCPCongestion, c.QUICCongestion, c.H3Listen != ""); err != nil {
		return ServerConfig{}, err
	}
	if _, err := egress.New(c.EgressProxy, c.EgressDNS); err != nil {
		return ServerConfig{}, ErrConfig
	}
	if c.ProtocolPolicy.Validate() != nil || c.ProtocolPolicy == contract.ProtocolStrict && (c.BondHub || c.BondUpstream != "" || c.ClusterFile != "") {
		return ServerConfig{}, ErrConfig
	}
	if _, err := stealth.ParseTimingJitter(c.TimingJitter, c.AdaptivePadding); err != nil {
		return ServerConfig{}, ErrConfig
	}
	if stealth.ValidateFragmentation(c.AdaptiveFragmentation, c.AdaptivePadding) != nil {
		return ServerConfig{}, ErrConfig
	}
	if stealth.ValidateTrafficShaping(c.TrafficShaping, c.AdaptivePadding) != nil {
		return ServerConfig{}, ErrConfig
	}
	if stealth.ValidateProbeKey(c.ProbeKey, c.ProtocolPolicy == contract.ProtocolStrict) != nil {
		return ServerConfig{}, ErrConfig
	}
	if c.XHTTPPath != "" || c.XHTTPHost != "" {
		settings, err := xhttp.Normalize(c.XHTTPPath, c.XHTTPHost)
		if err != nil {
			return ServerConfig{}, ErrConfig
		}
		c.XHTTPPath, c.XHTTPHost = settings.Path, settings.Host
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return ServerConfig{}, ErrConfig
	}
	if c.H3Listen != "" {
		if _, _, err := net.SplitHostPort(c.H3Listen); err != nil {
			return ServerConfig{}, ErrConfig
		}
	}
	if c.BondHub && c.BondUpstream != "" || c.ClusterFile != "" && !c.BondHub {
		return ServerConfig{}, ErrConfig
	}
	if c.BondUpstream != "" {
		if _, err := cluster.Origin(c.BondUpstream); err != nil {
			return ServerConfig{}, ErrConfig
		}
	}
	if _, err := tlsidentity.Normalize(c.BondSNI, c.BondPin); err != nil {
		return ServerConfig{}, ErrConfig
	}
	return c, nil
}

func Generate(o Options) error {
	if o.VATStatic && (o.Transport != "vat" || o.JoinLinkFile != "") {
		return ErrSetup
	}
	if err := stealth.ValidateTimingJitter(o.TimingJitter, o.AdaptivePadding); err != nil {
		return ErrSetup
	}
	if stealth.ValidateFragmentation(o.AdaptiveFragmentation, o.AdaptivePadding) != nil {
		return ErrSetup
	}
	if stealth.ValidateTrafficShaping(o.TrafficShaping, o.AdaptivePadding) != nil {
		return ErrSetup
	}
	if o.ProbeGuard && o.ProtocolPolicy != contract.ProtocolStrict {
		return ErrSetup
	}
	if o.ProtocolPolicy.Validate() != nil || o.ProtocolPolicy == contract.ProtocolStrict && o.JoinLinkFile != "" {
		return ErrSetup
	}
	if o.ProtocolPolicy == contract.ProtocolDirect {
		o.ProtocolPolicy = "" // Preserve the old default JSON/profile format.
	}
	if o.JoinLinkFile != "" && (o.XHTTPPath != "" || o.XHTTPHost != "") {
		return ErrSetup
	}
	u, err := cluster.Origin(o.Server)
	if err != nil {
		return ErrSetup
	}
	policy, err := tlsidentity.Normalize(o.SNI, "")
	if err != nil {
		return ErrSetup
	}
	name := u.Hostname()
	if policy.SNI != "" {
		name = policy.SNI
	} else if net.ParseIP(name) == nil {
		policy.SNI = strings.ToLower(name)
	}
	var local tlsidentity.LocalIdentity
	var pair tls.Certificate
	if o.AutoCertificate {
		// Generated identities are for the server's own address, not aliases
		// belonging to another service. Keep explicit trust provisioning.
		if o.Certificate != "" || o.PrivateKey != "" || o.CACertFile != "" || o.JoinLinkFile != "" || !strings.EqualFold(name, u.Hostname()) {
			return ErrSetup
		}
		local, err = tlsidentity.GenerateLocalIdentity(name)
		if err != nil {
			return ErrSetup
		}
		pair, err = tls.X509KeyPair(local.CertificatePEM, local.PrivateKeyPEM)
	} else {
		pair, err = tls.LoadX509KeyPair(o.Certificate, o.PrivateKey)
	}
	if err != nil || len(pair.Certificate) == 0 {
		return ErrSetup
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return ErrSetup
	}
	var roots *x509.CertPool
	if o.AutoCertificate {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(local.CertificatePEM) {
			return ErrSetup
		}
	} else {
		roots, err = x509.SystemCertPool()
		if err != nil {
			return ErrSetup
		}
	}
	if o.CACertFile != "" {
		data, err := os.ReadFile(o.CACertFile)
		if err != nil || !roots.AppendCertsFromPEM(data) {
			return ErrSetup
		}
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return ErrSetup
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil || time.Until(leaf.NotAfter) < 24*time.Hour {
		return ErrSetup
	}
	policy.PinSHA256 = tlsidentity.Pin(leaf)
	out, err := filepath.Abs(o.Output)
	if err != nil {
		return ErrSetup
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(out))
	if err != nil {
		return ErrSetup
	}
	out = filepath.Join(parent, filepath.Base(out))
	var certPath, keyPath string
	if o.AutoCertificate {
		certPath, keyPath = filepath.Join(out, "cert.pem"), filepath.Join(out, "key.pem")
	} else {
		certPath, err = filepath.Abs(o.Certificate)
		if err != nil {
			return ErrSetup
		}
		keyPath, err = filepath.Abs(o.PrivateKey)
		if err != nil {
			return ErrSetup
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	listen := net.JoinHostPort("", port)
	config := ServerConfig{EnableUDP: o.EnableUDP, Padding: o.Padding, AdaptivePadding: o.AdaptivePadding, AdaptiveFragmentation: o.AdaptiveFragmentation, TrafficShaping: o.TrafficShaping, Version: 1, Listen: listen, Certificate: certPath, PrivateKey: keyPath, Username: "vetroff", MaxTunnels: 256, MaxConnections: 512}
	config.ProtocolPolicy = o.ProtocolPolicy
	config.TimingJitter = stealth.FormatTimingJitter(o.TimingJitter)
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return ErrSetup
	}
	config.Password = base64.RawURLEncoding.EncodeToString(secret[:])
	linkConfig := profile.Config{Padding: o.Padding, BondUDP: o.EnableUDP && o.ProtocolPolicy != contract.ProtocolStrict, Version: 1, Servers: []string{u.String()}, Username: config.Username, Password: config.Password, SNI: policy.SNI, PinSHA256: policy.PinSHA256, Encryption: "tls13", TLSBackend: o.TLSBackend, Transport: o.Transport, XHTTPPath: o.XHTTPPath, XHTTPHost: o.XHTTPHost, Bond: true, Discover: true, AdaptivePadding: o.AdaptivePadding, AdaptiveFragmentation: o.AdaptiveFragmentation, TrafficShaping: o.TrafficShaping, TimingJitter: stealth.FormatTimingJitter(o.TimingJitter)}
	linkConfig.ProtocolPolicy = o.ProtocolPolicy
	if o.VATStatic {
		linkConfig.Discover = false
	}
	if o.ProbeGuard {
		probeKey, err := stealth.GenerateProbeKey()
		if err != nil {
			return ErrSetup
		}
		config.ProbeKey = probeKey
		linkConfig.ProbeKey = probeKey
	}
	if o.ProtocolPolicy == contract.ProtocolStrict {
		linkConfig.Bond, linkConfig.Discover = false, false
	}
	if o.WebRoot != "" {
		config.WebRoot, err = filepath.Abs(o.WebRoot)
		if err != nil {
			return ErrSetup
		}
		public, err := filepath.EvalSymlinks(config.WebRoot)
		if err != nil {
			return ErrSetup
		}
		info, err := os.Stat(public)
		if err != nil || !info.IsDir() {
			return ErrSetup
		}
		for _, private := range []string{out, keyPath, o.JoinLinkFile} {
			if private == "" {
				continue
			}
			private, err = filepath.Abs(private)
			if err != nil {
				return ErrSetup
			}
			if resolved, err := filepath.EvalSymlinks(private); err == nil {
				private = resolved
			}
			rel, err := filepath.Rel(public, private)
			if err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
				return ErrSetup
			}
		}
	}
	if o.JoinLinkFile != "" {
		joined, err := profile.ReadSecretFile(o.JoinLinkFile)
		if err != nil || !joined.Discover || joined.Reality != nil {
			return ErrSetup
		}
		config.Username, config.Password = joined.Username, joined.Password
		config.BondUpstream = joined.Servers[0]
		config.BondSNI, config.BondPin = joined.SNI, joined.PinSHA256
		if o.UpstreamCAFile != "" {
			config.BondCA, err = filepath.Abs(o.UpstreamCAFile)
			if err != nil {
				return ErrSetup
			}
		}
		linkConfig = joined
	} else if o.ProtocolPolicy != contract.ProtocolStrict {
		config.BondHub = true
		config.ClusterFile = filepath.Join(out, "cluster.json")
	}
	if linkConfig.Transport == "vat" || linkConfig.Transport == "h3-post" || linkConfig.Transport == "h3-connect" {
		config.H3Listen = listen
	}
	if err := ValidateCongestion(o.TCPCongestion, o.QUICCongestion, config.H3Listen != ""); err != nil {
		return err
	}
	config.TCPCongestion, config.QUICCongestion = congestion.Canonical(o.TCPCongestion), congestion.Canonical(o.QUICCongestion)
	if o.JoinLinkFile == "" && xhttp.IsMode(linkConfig.Transport) && linkConfig.XHTTPPath == "" {
		// The route is independent of the access secret. Joined/builtin profiles
		// retain their existing route rather than silently generating a new one.
		var route [16]byte
		if _, err := rand.Read(route[:]); err != nil {
			return ErrSetup
		}
		linkConfig.XHTTPPath = "/api/" + base64.RawURLEncoding.EncodeToString(route[:]) + "/"
	}
	if linkConfig.XHTTPPath != "" || linkConfig.XHTTPHost != "" {
		settings, err := xhttp.Normalize(linkConfig.XHTTPPath, linkConfig.XHTTPHost)
		if err != nil {
			return ErrSetup
		}
		linkConfig.XHTTPPath, linkConfig.XHTTPHost = settings.Path, settings.Host
		config.XHTTPPath, config.XHTTPHost = settings.Path, settings.Host
	}
	link, err := profile.Encode(linkConfig)
	if err != nil {
		return ErrSetup
	}
	node := cluster.Node{URL: u.String(), Weight: 1, SNI: policy.SNI, PinSHA256: policy.PinSHA256}
	// Refuse existing directories: no key, credential or link is overwritten.
	if os.Mkdir(out, 0700) != nil {
		return ErrSetup
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(out)
		}
	}()
	writeJSON := func(name string, value any) error {
		b, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(out, name), append(b, '\n'), 0600)
	}
	if o.AutoCertificate {
		if os.WriteFile(certPath, local.CertificatePEM, 0600) != nil || os.WriteFile(keyPath, local.PrivateKeyPEM, 0600) != nil {
			return ErrSetup
		}
	}
	if writeJSON("server.json", config) != nil || writeJSON("node.json", node) != nil || os.WriteFile(filepath.Join(out, "connection.txt"), []byte(link+"\n"), 0600) != nil {
		return ErrSetup
	}
	if config.BondHub && writeJSON("cluster.json", cluster.Config{Version: 1, Nodes: []cluster.Node{node}}) != nil {
		return ErrSetup
	}
	success = true
	return nil
}

// AddNode changes only topology. The node file contains public identity, never
// credentials/private keys. Replacement is atomic in the coordinator directory.
func AddNode(serverFile, nodeFile string) error {
	server, err := ReadServer(serverFile)
	if err != nil || !server.BondHub || server.ClusterFile == "" {
		return ErrConfig
	}
	lock, err := os.OpenFile(server.ClusterFile+".lock", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrConfig
	}
	defer func() { lock.Close(); os.Remove(lock.Name()) }()
	f, err := os.Open(nodeFile)
	if err != nil {
		return ErrConfig
	}
	var node cluster.Node
	err = safejson.Decode(f, cluster.MaxBytes, &node)
	f.Close()
	if err != nil {
		return ErrConfig
	}
	encoded, _ := json.Marshal(cluster.Config{Version: 1, Nodes: []cluster.Node{node}})
	one, err := cluster.DecodeConfig(strings.NewReader(string(encoded)))
	if err != nil {
		return ErrConfig
	}
	node = one.Nodes[0]
	f, err = os.Open(server.ClusterFile)
	if err != nil {
		return ErrConfig
	}
	config, err := cluster.DecodeConfig(f)
	f.Close()
	if err != nil {
		return ErrConfig
	}
	replaced := false
	newOrigin, _ := cluster.Origin(node.URL)
	for i, n := range config.Nodes {
		oldOrigin, _ := cluster.Origin(n.URL)
		if cluster.OriginKey(oldOrigin) == cluster.OriginKey(newOrigin) {
			config.Nodes[i] = node
			replaced = true
		}
	}
	if !replaced {
		config.Nodes = append(config.Nodes, node)
	}
	encoded, _ = json.MarshalIndent(config, "", "  ")
	if _, err := cluster.DecodeConfig(strings.NewReader(string(encoded))); err != nil {
		return ErrConfig
	}
	tmp, err := os.CreateTemp(filepath.Dir(server.ClusterFile), ".cluster-*")
	if err != nil {
		return ErrConfig
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(append(encoded, '\n')); err != nil {
		tmp.Close()
		return ErrConfig
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return ErrConfig
	}
	if err = tmp.Close(); err != nil {
		return ErrConfig
	}
	if os.Rename(tmp.Name(), server.ClusterFile) != nil {
		return ErrConfig
	}
	return nil
}
