package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/access"
	"github.com/SawaMEN/VetroffProxy/internal/authheader"
	"github.com/SawaMEN/VetroffProxy/internal/bootstrap"
	"github.com/SawaMEN/VetroffProxy/internal/browserprofile"
	"github.com/SawaMEN/VetroffProxy/internal/buildinfo"
	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/contract"
	"github.com/SawaMEN/VetroffProxy/internal/egress"
	"github.com/SawaMEN/VetroffProxy/internal/neqo"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/profile"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
	"github.com/SawaMEN/VetroffProxy/internal/stealth"
	"github.com/SawaMEN/VetroffProxy/internal/transportengine"
	"github.com/SawaMEN/VetroffProxy/internal/tunnel"
	"github.com/SawaMEN/VetroffProxy/internal/xhttp"
)

// Use Mozilla by default when NSS or the bundled Necko runtime is present.
func defaultClientEngine() string {
	if buildinfo.NSSAvailable || transportengine.DefaultNeckoBundle() != "" {
		return "auto"
	}
	return "builtin"
}

func tlsBackendHelp() string {
	if buildinfo.MozillaOnly {
		return i18n.Text("TLS backend: auto or nss")
	}
	return i18n.Text("TLS backend: auto, go or nss")
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	args, err := i18n.SelectLanguage(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	os.Args = append([]string{os.Args[0]}, args...)
	if len(os.Args) < 2 {
		usage()
	}
	user := os.Getenv("VETROFF_USER")
	password := os.Getenv("VETROFF_PASSWORD")

	switch os.Args[1] {
	case "reality-keygen":
		if err := realityKeygen(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	case "init-tls":
		if err := initTLSCommand(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	case "doctor":
		ctx, stop := processContext()
		defer stop()
		if err := doctorCommand(ctx, os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	case "check-config":
		if err := checkConfigCommand(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	case "access":
		if err := accessCommand(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	case "congestion":
		fs := i18n.NewFlagSet("vetroff congestion")
		asJSON := fs.Bool("json", false, i18n.Text("print profiles as JSON"))
		i18n.Parse(fs, os.Args[2:])
		if err := printCongestion(os.Stdout, *asJSON); err != nil {
			log.Fatal(err)
		}
		return
	case "version":
		fs := i18n.NewFlagSet("vetroff version")
		asJSON := fs.Bool("json", false, i18n.Text("print machine-readable build information"))
		i18n.Parse(fs, os.Args[2:])
		info := buildinfo.Current()
		if *asJSON {
			if err := json.NewEncoder(os.Stdout).Encode(info); err != nil {
				log.Fatal(err)
			}
		} else {
			fmt.Printf("VetroffProxy %s (%s %s/%s, %s, %s)\n", info.Version, info.Commit, info.GOOS, info.GOARCH, info.BuildFlavor, info.ProtocolDraft)
		}

	case "setup":
		fs := i18n.NewFlagSet("vetroff setup")
		tcpCC, quicCC := congestionFlags(fs)
		protocolPolicy := fs.String("protocol-policy", "builtin", "protocol confirmation: builtin or strict (strict generates a direct single-node profile)")
		xhttpPath := fs.String("xhttp-path", "", i18n.Text("XHTTP path prefix (setup generates a random route by default)"))
		xhttpHost := fs.String("xhttp-host", "", i18n.Text("outer XHTTP Host override (does not change TLS SNI)"))
		server := fs.String("server", "", i18n.Text("remote HTTPS proxy URL"))
		cert := fs.String("cert", "", i18n.Text("TLS certificate PEM"))
		key := fs.String("key", "", i18n.Text("TLS private key PEM"))
		vatStatic := fs.Bool("vat-static", false, "generate a single-origin VAT link for clients with protected sockets, without discovery")
		autoCert := fs.Bool("auto-cert", false, "generate a local TLS certificate for the server address")
		out := fs.String("out", "vetroff-config", i18n.Text("new private configuration directory (must not exist)"))
		transport := fs.String("transport", "h2-connect", i18n.Text("native transport: h2-connect, h2-post, h3-post, h3-connect, vat, wss, xhttp-stream-one, xhttp-stream-up or xhttp-packet-up (no external proxy)"))
		backend := fs.String("tls-backend", "auto", tlsBackendHelp())
		sni := fs.String("sni", "", i18n.Text("verified TLS server name (default: URL hostname)"))
		ca := fs.String("ca-cert", "", i18n.Text("additional trusted certificate PEM"))
		join := fs.String("join-link-file", "", i18n.Text("join a main node using its connection file"))
		upstreamCA := fs.String("bond-ca-cert", "", i18n.Text("additional trusted PEM for the common exit"))
		web := fs.String("web-root", "", i18n.Text("public website directory for ordinary requests and rejected probes"))
		enableUDP := fs.Bool("enable-udp", false, i18n.Text("experimental SOCKS5 UDP request/response relay on generated server"))
		padding := fs.Bool("padding", false, "enable initial padding on the generated client and server")
		adaptivePadding := fs.Bool("adaptive-padding", false, "enable adaptive padding in generated profiles")
		adaptiveFragmentation := fs.Bool("adaptive-fragmentation", false, "vary inner adaptive-v1 record sizes (requires --adaptive-padding)")
		trafficShaping := fs.Bool("traffic-shaping", false, "bounded adaptive-v1 padding budget and size classes")
		probeGuard := fs.Bool("probe-guard", false, "generate a separate HMAC probe key for strict client/server profiles")
		timingJitter := fs.Duration("timing-jitter", 0, "optional delay for short adaptive frames (0..5ms); requires --adaptive-padding")
		i18n.Parse(fs, os.Args[2:])
		wirePolicy, err := contract.ParseProtocolPolicy(*protocolPolicy)
		if err != nil {
			log.Fatal(err)
		}
		if *probeGuard && wirePolicy != contract.ProtocolStrict {
			log.Fatal("--probe-guard setup requires --protocol-policy strict")
		}
		if err := stealth.ValidateTimingJitter(*timingJitter, *adaptivePadding); err != nil {
			log.Fatal(err)
		}
		if err := stealth.ValidateFragmentation(*adaptiveFragmentation, *adaptivePadding); err != nil {
			log.Fatal(err)
		}
		if err := stealth.ValidateTrafficShaping(*trafficShaping, *adaptivePadding); err != nil {
			log.Fatal(err)
		}
		if err := bootstrap.Generate(bootstrap.Options{VATStatic: *vatStatic, TCPCongestion: *tcpCC, QUICCongestion: *quicCC, Padding: *padding, AutoCertificate: *autoCert, AdaptivePadding: *adaptivePadding, ProbeGuard: *probeGuard, AdaptiveFragmentation: *adaptiveFragmentation, TrafficShaping: *trafficShaping, TimingJitter: *timingJitter, ProtocolPolicy: wirePolicy, Server: *server, Certificate: *cert, PrivateKey: *key, Output: *out, SNI: *sni, CACertFile: *ca, JoinLinkFile: *join, UpstreamCAFile: *upstreamCA, WebRoot: *web, TLSBackend: *backend, Transport: *transport, XHTTPPath: *xhttpPath, XHTTPHost: *xhttpHost, EnableUDP: *enableUDP}); err != nil {
			log.Fatal(i18n.Text(err.Error()))
		}
		fmt.Println(i18n.Text("configuration created: server.json, connection.txt and node.json (secrets not printed)"))
		return
	case "cluster-add":
		fs := i18n.NewFlagSet("vetroff cluster-add")
		config := fs.String("config", "", i18n.Text("private server configuration JSON"))
		node := fs.String("node-file", "", i18n.Text("public node identity JSON to add or update"))
		i18n.Parse(fs, os.Args[2:])
		if err := bootstrap.AddNode(*config, *node); err != nil {
			log.Fatal(i18n.Text(err.Error()))
		}
		fmt.Println(i18n.Text("cluster updated; new sessions receive the change on refresh"))
		return
	case "server":
		fs := i18n.NewFlagSet("vetroff server")
		tcpCC, quicCC := congestionFlags(fs)
		realityFile := realityFlag(fs)
		protocolPolicy := fs.String("protocol-policy", "builtin", "protocol confirmation: builtin or strict (TCP/UDP; incompatible with bond/discovery)")
		eventsJSON := fs.Bool("events-json", false, "emit process lifecycle JSON lines on stdout (schema 1)")
		stdinEOF := fs.Bool("shutdown-on-stdin-eof", false, "gracefully stop when the host closes stdin")
		xhttpPath := fs.String("xhttp-path", "", i18n.Text("XHTTP path prefix (default: built-in route)"))
		xhttpHost := fs.String("xhttp-host", "", i18n.Text("outer XHTTP Host override (does not change TLS SNI)"))
		configFile := fs.String("config", "", i18n.Text("private server configuration JSON"))
		usersFile := fs.String("users-file", "", i18n.Text("private access policy JSON; reload with SIGHUP"))
		usersState := fs.String("users-state", "", i18n.Text("durable access ledger in a private directory"))
		h3Listen := fs.String("h3-listen", "", i18n.Text("optional native HTTP/3 UDP listening address"))
		listen := fs.String("listen", "127.0.0.1:8443", i18n.Text("HTTPS listening address"))
		cert := fs.String("cert", "", i18n.Text("TLS certificate PEM"))
		key := fs.String("key", "", i18n.Text("TLS private key PEM"))
		padding := fs.Bool("padding", false, i18n.Text("enable experimental negotiated initial-record padding"))
		adaptivePadding := fs.Bool("adaptive-padding", false, "enable experimental negotiated adaptive-v1 continuous padding")
		adaptiveFragmentation := fs.Bool("adaptive-fragmentation", false, "vary inner adaptive-v1 downlink record sizes")
		trafficShaping := fs.Bool("traffic-shaping", false, "cap adaptive-v1 downlink padding and target size classes")
		timingJitter := fs.Duration("timing-jitter", 0, "max delay for small adaptive downlink records (0..5ms)")
		probeKey := os.Getenv("VETROFF_PROBE_KEY")
		egressProxy := fs.String("egress-proxy", "", "SOCKS5 exit for all destination TCP/UDP; numeric proxy IP:port, no direct fallback")
		egressDNS := fs.String("egress-dns", "", "numeric DNS IP:port through the SOCKS5 exit (default 1.1.1.1:53)")
		bondHub := fs.Bool("bond-hub", false, i18n.Text("enable common exit for bonded streams"))
		bondRelay := fs.String("bond-upstream", "", i18n.Text("trusted HTTPS common exit; run this server as a bond relay"))
		bondReality := fs.String("bond-reality-config", "", "REALITY client identity for the common exit over HTTP/2")
		bondCA := fs.String("bond-ca-cert", "", i18n.Text("additional trusted PEM for the common exit"))
		bondSNI := fs.String("bond-sni", "", i18n.Text("verified TLS server name for the common exit"))
		bondPin := fs.String("bond-pin-sha256", "", i18n.Text("additional SPKI pin for the common exit"))
		clusterFile := fs.String("cluster-file", "", i18n.Text("cluster JSON file served by the common exit (requires --bond-hub)"))
		maxTunnels := fs.Int("max-tunnels", 256, i18n.Text("maximum active authenticated tunnels, including destination dialing"))
		maxConnections := fs.Int("max-connections", 512, i18n.Text("maximum accepted sockets including incomplete TLS handshakes"))
		webRoot := fs.String("web-root", "", i18n.Text("public website directory for ordinary requests and rejected probes"))
		allowPrivate := fs.Bool("allow-private", false, i18n.Text("permit private/loopback destination IPs (unsafe on public deployments)"))
		enableUDP := fs.Bool("enable-udp", false, i18n.Text("enable experimental authenticated UDP relay (one request/response per HTTPS POST)"))
		i18n.Parse(fs, os.Args[2:])
		wirePolicy, err := contract.ParseProtocolPolicy(*protocolPolicy)
		if err != nil {
			log.Fatal(err)
		}
		if *configFile != "" {
			conflict := false
			fs.Visit(func(f *flag.Flag) {
				if f.Name != "config" && f.Name != "lang" && f.Name != "events-json" && f.Name != "shutdown-on-stdin-eof" {
					conflict = true
				}
			})
			if conflict {
				log.Fatal(i18n.Text("server config cannot be combined with server-setting flags"))
			}
			config, err := bootstrap.ReadServer(*configFile)
			if err != nil {
				log.Fatal(i18n.Text(err.Error()))
			}
			*egressProxy, *egressDNS = config.EgressProxy, config.EgressDNS
			user, password = config.Username, config.Password
			*usersFile, *usersState = config.UsersFile, config.UsersState
			*listen, *cert, *key = config.Listen, config.Certificate, config.PrivateKey
			*h3Listen = config.H3Listen
			*tcpCC, *quicCC = config.TCPCongestion, config.QUICCongestion
			*enableUDP = config.EnableUDP
			*padding, *allowPrivate = config.Padding, config.AllowPrivate
			*adaptivePadding = config.AdaptivePadding
			probeKey = config.ProbeKey
			*adaptiveFragmentation = config.AdaptiveFragmentation
			*trafficShaping = config.TrafficShaping
			*timingJitter, err = stealth.ParseTimingJitter(config.TimingJitter, config.AdaptivePadding)
			if err != nil {
				log.Fatal(err)
			}
			*xhttpPath, *xhttpHost = config.XHTTPPath, config.XHTTPHost
			*webRoot, *clusterFile = config.WebRoot, config.ClusterFile
			*bondHub, *bondRelay, *bondCA = config.BondHub, config.BondUpstream, config.BondCA
			*bondSNI, *bondPin = config.BondSNI, config.BondPin
			*maxTunnels, *maxConnections = config.MaxTunnels, config.MaxConnections
			wirePolicy = config.ProtocolPolicy
		} else if err := bootstrap.ValidateCongestion(*tcpCC, *quicCC, *h3Listen != ""); err != nil {
			log.Fatal(i18n.Text(err.Error()))
		}
		if err := stealth.ValidateTimingJitter(*timingJitter, *adaptivePadding); err != nil {
			log.Fatal(err)
		}
		if err := stealth.ValidateFragmentation(*adaptiveFragmentation, *adaptivePadding); err != nil {
			log.Fatal(err)
		}
		if err := stealth.ValidateTrafficShaping(*trafficShaping, *adaptivePadding); err != nil {
			log.Fatal(err)
		}
		if err := stealth.ValidateProbeKey(probeKey, wirePolicy == contract.ProtocolStrict); err != nil {
			log.Fatal(err)
		}
		if wirePolicy == contract.ProtocolStrict && (*bondHub || *bondRelay != "" || *clusterFile != "") {
			log.Fatal("strict protocol policy is not supported with bond/discovery")
		}
		var controller *access.Controller
		if *usersFile != "" || *usersState != "" {
			if *usersFile == "" || *usersState == "" || user != "" || password != "" {
				log.Fatal("users-file and users-state require exclusive access mode")
			}
			if err := checkAccessPaths(*usersFile, *usersState); err != nil {
				log.Fatal(err)
			}
			policy, err := readAccessPolicy(*usersFile, *bondRelay != "")
			if err != nil {
				log.Fatal(err)
			}
			controller, err = access.New(policy, *usersState)
			if err != nil {
				log.Fatal(err)
			}
			defer controller.Close()
		} else if !authheader.ValidCredentials(user, password) {
			log.Fatal(i18n.Text("set VETROFF_USER and VETROFF_PASSWORD (nonempty)"))
		}

		if *maxTunnels <= 0 {
			log.Fatal(i18n.Text("--max-tunnels must be positive"))
		}
		if *maxConnections <= 0 || *maxConnections > 65536 {
			log.Fatal(i18n.Text("invalid connection limit"))
		}
		var realityServer *reality.Server
		if *realityFile != "" {
			if *cert != "" || *key != "" || *webRoot != "" {
				log.Fatal("REALITY requires a dedicated server without certificate files or web root")
			}
			if !nsstls.RealityAvailable() || (*h3Listen != "" && (!neqo.Available || !nsstls.RealityQUICAvailable())) {
				log.Fatal(reality.ErrUnavailable)
			}
			realityServer, err = reality.LoadServer(*realityFile)
			if err != nil {
				log.Fatal(err)
			}
		} else if *cert == "" || *key == "" {
			log.Fatal(i18n.Text("--cert and --key are required"))
		}
		var cover http.Handler
		if *webRoot != "" {
			if err := tunnel.CheckPublicRoot(*webRoot, *key, *configFile, *clusterFile, *usersFile, *usersState, *bondReality); err != nil {
				log.Fatal(i18n.Text("public website overlaps private configuration"))
			}
			var err error
			cover, err = tunnel.NewCover(*webRoot)
			if err != nil {
				log.Fatal(err)
			}
		}
		if *bondReality != "" && (*bondRelay == "" || *bondCA != "" || *bondSNI != "" || *bondPin != "") {
			log.Fatal("--bond-reality-config requires --bond-upstream without CA, SNI or pin overrides")
		}
		if *bondHub && *bondRelay != "" {
			log.Fatal(i18n.Text("choose either --bond-hub or --bond-upstream"))
		}
		carrierSettings, err := xhttp.Normalize(*xhttpPath, *xhttpHost)
		if err != nil {
			log.Fatal(i18n.Text("invalid XHTTP path or Host"))
		}
		exit, err := egress.New(*egressProxy, *egressDNS)
		if err != nil {
			log.Fatal(err)
		}
		handler := &tunnel.Server{QUICCongestion: *quicCC, Egress: exit, RequireProtocolNegotiation: wirePolicy == contract.ProtocolStrict, Access: controller, BondRelayOnly: controller != nil && *bondRelay != "", XHTTPSettings: carrierSettings, Username: user, Password: password, AllowPrivate: *allowPrivate, EnableUDP: *enableUDP, Cover: cover, Padding: *padding, AdaptivePadding: *adaptivePadding, ProbeKey: probeKey, AdaptiveFragmentation: *adaptiveFragmentation, TrafficShaping: *trafficShaping, TimingJitter: *timingJitter, MaxTunnels: *maxTunnels}
		if *bondHub {
			hub := handler.NewBondHub()
			defer hub.Close()
			handler.Bond = hub
		}
		if *bondRelay != "" {
			relayUser, relayPassword := user, password
			if controller != nil {
				relayUser, relayPassword = "transport-only", "not-forwarded"
			}
			var relay http.Handler
			var closeRelay func()
			if *bondReality != "" {
				relay, closeRelay, err = tunnel.NewBondRelayReality(*bondRelay, relayUser, relayPassword, *bondReality)
			} else {
				relay, closeRelay, err = tunnel.NewBondRelayIdentity(*bondRelay, relayUser, relayPassword, *bondCA, *bondSNI, *bondPin)
			}
			if err != nil {
				log.Fatal(err)
			}
			defer closeRelay()
			handler.Bond = relay
		}
		if *clusterFile != "" {
			if err := handler.ConfigureCluster(*clusterFile); err != nil {
				log.Fatal(err)
			}
		}
		if controller != nil {
			stop := watchAccess(controller, *usersFile, *bondRelay != "")
			defer stop()
		}
		tlsConfig := serverTLS(nil)
		if realityServer == nil {
			certificates, err := newServerCertificateStore(*cert, *key)
			if err != nil {
				log.Fatal(err)
			}
			tlsConfig.GetCertificate = certificates.Get
			stopCertificates := watchCertificate(certificates.Reload)
			defer stopCertificates()
		} else {
			tlsConfig.NextProtos = []string{"h2"}
		}
		ctx, stopProcess := processContext()
		defer stopProcess()
		shutdownOnEOF(*stdinEOF, stopProcess)
		server := &http.Server{
			Addr:              *listen,
			Handler:           handler,
			TLSConfig:         tlsConfig,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       90 * time.Second,
			MaxHeaderBytes:    32 << 10,
		}
		log.Printf(i18n.Text("HTTPS CONNECT listener: %s"), *listen)
		if realityServer != nil {
			log.Print("TCP TLS backend: experimental Mozilla NSS + REALITY")
		} else if buildinfo.NSSAvailable {
			log.Print("TCP TLS backend: Mozilla NSS")
		} else {
			log.Print("TCP TLS backend: legacy Go (non-native build)")
		}
		listener, err := net.Listen("tcp", *listen)
		if err != nil {
			log.Fatal(err)
		}
		if err := congestion.ApplyTCP(listener, *tcpCC); err != nil {
			listener.Close()
			log.Fatal(i18n.Text(err.Error()))
		}
		var udp net.PacketConn
		if *h3Listen != "" {
			udp, err = net.ListenPacket("udp", *h3Listen)
			if err != nil {
				listener.Close()
				log.Fatal(err)
			}
		}
		ready := processEvent{Sequence: 1, Type: "ready", Role: "server", TCPListen: listener.Addr().String()}
		if udp != nil {
			ready.UDPListen = udp.LocalAddr().String()
			if realityServer != nil {
				log.Printf("HTTP/3 backend: experimental Mozilla Neqo + NSS REALITY QUIC v1 (connection limit %d)", min(*maxConnections, 512))
			} else if neqo.Available {
				log.Printf("HTTP/3 backend: Mozilla Neqo (connection limit %d)", min(*maxConnections, 512))
			}
		}
		if err := emitProcessEvent(*eventsJSON, ready); err != nil {
			log.Fatal("process event output failed")
		}
		serveErr := serveListeners(ctx, server, handler, listener, udp, *maxConnections, realityServer)
		outcome := "shutdown"
		if serveErr != nil {
			outcome = "serve_failed"
		}
		if err := emitProcessEvent(*eventsJSON, processEvent{Sequence: 2, Type: "stopped", Role: "server", Outcome: outcome}); err != nil {
			log.Fatal("process event output failed")
		}
		if serveErr != nil {
			log.Fatal(serveErr)
		}
		return

	case "client", "share":
		fs := i18n.NewFlagSet("vetroff " + os.Args[1])
		protocolPolicy := fs.String("protocol-policy", "builtin", "protocol confirmation: builtin or strict; a connection profile owns this setting")
		eventsJSON, stdinEOF := new(bool), new(bool)
		tcpCC, quicCC := new(string), new(string)
		if os.Args[1] == "client" {
			tcpCC, quicCC = congestionFlags(fs)
		}
		var tun tunOptions
		realityFile := realityFlag(fs)
		var inlineReality *reality.ClientConfig
		if os.Args[1] == "client" {
			fs.BoolVar(eventsJSON, "events-json", false, "emit process lifecycle JSON lines on stdout (schema 1)")
			fs.BoolVar(stdinEOF, "shutdown-on-stdin-eof", false, "gracefully stop when the host closes stdin")
			fs.StringVar(&tun.device, "tun-device", "", "optional Linux TUN device managed by tun2socks")
			fs.StringVar(&tun.helper, "tun-helper", "", "absolute path to trusted tun2socks v2 executable")
			fs.IntVar(&tun.mtu, "tun-mtu", 1500, "TUN MTU (1280..9000)")
		}
		xhttpPath := fs.String("xhttp-path", "", i18n.Text("XHTTP path prefix (default: built-in route)"))
		xhttpHost := fs.String("xhttp-host", "", i18n.Text("outer XHTTP Host override (does not change TLS SNI)"))
		link := fs.String("link", "", i18n.Text("vetroff connection link (prefer --link-file for secrets)"))
		linkFile := fs.String("link-file", "", i18n.Text("read vetroff connection link from file or - for stdin"))
		shareOut, qrOut := new(string), new(string)
		if os.Args[1] == "share" {
			fs.StringVar(qrOut, "qr-out", "", "create a private PNG containing the connection link")
			fs.StringVar(shareOut, "out", "", i18n.Text("create private mode-0600 connection link file instead of printing credentials"))
		}
		enableUDP := new(bool)
		udpStream := new(bool)
		udpMultiNode := new(bool)
		fs.BoolVar(enableUDP, "enable-udp", false, i18n.Text("enable experimental SOCKS5 UDP ASSOCIATE"))
		if os.Args[1] == "client" {
			fs.BoolVar(udpStream, "udp-stream", false, i18n.Text("opt in to persistent multiplexed UDP stream v2 (requires --enable-udp)"))
			fs.BoolVar(udpMultiNode, "udp-multi-node", false, i18n.Text("opt in to per-destination UDP v2 stream sharding across explicit trusted servers"))
		}
		listen := fs.String("listen", "127.0.0.1:1080", i18n.Text("local SOCKS5 listening address"))
		maxConnections := fs.Int("max-connections", 256, i18n.Text("maximum local SOCKS sockets including incomplete handshakes"))
		server := fs.String("server", "", i18n.Text("remote HTTPS proxy URL"))
		var fallbacks serverURLs
		fs.Var(&fallbacks, "fallback-server", i18n.Text("explicit trusted HTTPS proxy fallback (repeat up to seven times)"))
		bondPipeline := fs.String("bond-pipeline", "auto", i18n.Text("bond pipeline: auto, 4 or 8 (higher depth uses more memory)"))
		bondLanes := new(bool)
		bondRoute := new(string)
		bondAdaptive := new(bool)
		bondAutoTune := new(bool)
		bondTraffic := new(string)
		*bondTraffic = "builtin"
		if os.Args[1] == "client" {
			fs.BoolVar(bondLanes, "bond-lanes", false, i18n.Text("persistent bond channels and small-write batching (requires --bond)"))
			fs.StringVar(bondRoute, "bond-route", "builtin", i18n.Text("bond path scheduling: builtin or smart (requires --bond --discover and direct hub entry)"))
			fs.BoolVar(bondAdaptive, "bond-adaptive", false, i18n.Text("ACKed-data throughput and queue-aware bond scheduling (requires --bond)"))
			fs.BoolVar(bondAutoTune, "bond-autotune", false, i18n.Text("conservative 4/8-slot tuning from ACKed throughput (requires --bond --bond-adaptive)"))
			fs.StringVar(bondTraffic, "bond-traffic", "builtin", i18n.Text("opt-in Bond TCP traffic scheduling: builtin, auto, latency, throughput (requires --bond-adaptive)"))
		}
		bonded := fs.Bool("bond", false, i18n.Text("multi-node stream bonding; nodes must share one hub"))
		discover := fs.Bool("discover", false, i18n.Text("obtain trusted bond nodes and capacity weights from the main HTTPS node"))
		balance := fs.String("balance", "failover", i18n.Text("new-stream scheduling: failover, round-robin, least-active, adaptive"))
		attemptTimeout := fs.Duration("fallback-attempt-timeout", 5*time.Second, i18n.Text("setup time per endpoint when fallbacks are configured"))
		padding := fs.Bool("padding", false, i18n.Text("require experimental initial-record padding (server must enable it)"))
		adaptivePadding := fs.Bool("adaptive-padding", false, "require adaptive-v1 continuous padding (server must enable it)")
		adaptiveFragmentation := fs.Bool("adaptive-fragmentation", false, "vary inner adaptive-v1 uplink record sizes")
		trafficShaping := fs.Bool("traffic-shaping", false, "cap adaptive-v1 uplink padding and target size classes")
		timingJitter := fs.Duration("timing-jitter", 0, "max delay for small adaptive uplink records (0..5ms)")
		probeKey := os.Getenv("VETROFF_PROBE_KEY")
		neckoBundle := fs.String("necko-bundle", "", "verified Necko bundle directory (with --engine necko)")
		browserProfile := fs.String("browser-profile", "", i18n.Text("Firefox 162.0.1 (firefox-162) or firefox-158 settings for H2, XHTTP or H3"))
		engine := new(string)
		if os.Args[1] == "client" {
			fs.StringVar(engine, "engine", defaultClientEngine(), i18n.Text("local transport engine: auto, builtin, mozilla or necko"))
		}
		nativeTransport := fs.String("transport", "h2-connect", i18n.Text("native transport: h2-connect, h2-post, h3-post, h3-connect, vat, wss, xhttp-stream-one, xhttp-stream-up, xhttp-packet-up, or auto with --engine mozilla"))
		tlsBackend := fs.String("tls-backend", "auto", tlsBackendHelp())
		quicBackend, h3Fallback := new(string), new(string)
		quicTimeout := new(time.Duration)
		engineStatusInterval := new(time.Duration)
		nodeStatusInterval := new(time.Duration)
		bondMetricsInterval := new(time.Duration)
		if os.Args[1] == "client" {
			fs.DurationVar(engineStatusInterval, "engine-status-interval", 0, i18n.Text("optional local engine status JSON log interval; 0 disables, minimum 1s"))
			fs.DurationVar(nodeStatusInterval, "node-status-interval", 0, i18n.Text("optional local passive node metrics JSON log interval; 0 disables, minimum 1s"))
			fs.DurationVar(bondMetricsInterval, "bond-metrics-interval", 0, i18n.Text("optional local Bond path goodput and queue JSON log interval; 0 disables, minimum 1s"))
		}
		quicDefault := "quic-go"
		quicHelp := i18n.Text("QUIC client: quic-go or experimental neqo (h3-post, h3-connect or vat)")
		if buildinfo.MozillaOnly {
			quicDefault, quicHelp = "auto", i18n.Text("QUIC client: auto or neqo (h3-post, h3-connect or vat)")
		}
		*quicBackend = quicDefault
		fs.StringVar(h3Fallback, "h3-fallback", "", i18n.Text("QUIC handshake fallback: none or h2 (before sending a request)"))
		if os.Args[1] == "client" {
			fs.StringVar(quicBackend, "quic-backend", quicDefault, quicHelp)
			fs.DurationVar(quicTimeout, "quic-handshake-timeout", 0, i18n.Text("QUIC handshake budget (100ms through 10s, default 2s with fallback)"))
		}
		tlsProfile := new(string)
		*tlsProfile = "default"
		if os.Args[1] == "client" {
			fs.StringVar(tlsProfile, "tls-client-profile", "default", i18n.Text("TLS client profile: default, firefox-162 or firefox-158 (NSS 3.130 or 3.135)"))
		}
		h2Profile := fs.String("h2-receive-profile", "default", i18n.Text("HTTP/2 receive profile: default, firefox-162 or firefox-158"))
		sni := fs.String("sni", "", i18n.Text("verified TLS server name (default: URL hostname)"))
		pin := fs.String("pin-sha256", "", i18n.Text("additional server SPKI pin: sha256/base64"))
		encryption := fs.String("encryption", "tls13", i18n.Text("encryption: tls13 (secure negotiation only)"))
		connectTimeout := fs.Duration("connect-timeout", 15*time.Second, i18n.Text("maximum CONNECT setup time (does not limit stream lifetime)"))
		ca := fs.String("ca-cert", "", i18n.Text("additional trusted certificate PEM"))
		localBundle := new(string)
		nodePinsFile := new(string)
		allowPublicSOCKS := new(bool)
		if os.Args[1] == "client" {
			fs.StringVar(localBundle, "local-bundle", "", "explicitly trusted private directory containing connection.txt and cert.pem")
			fs.StringVar(nodePinsFile, "node-pins-file", "", i18n.Text("owner-only JSON with separate SPKI pins for each explicit trusted HTTPS server"))
			fs.BoolVar(allowPublicSOCKS, "socks-allow-lan", false, i18n.Text("explicitly permit non-loopback SOCKS5; requires local SOCKS password and a secure network"))
		}
		i18n.Parse(fs, os.Args[2:])
		explicit := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
		if *realityFile != "" {
			if *link != "" || *linkFile != "" || *localBundle != "" || *ca != "" || *sni != "" || *pin != "" || *nodePinsFile != "" {
				log.Fatal("REALITY file cannot be combined with links, CA, SNI override or pins")
			}
			if !explicit["quic-backend"] {
				*quicBackend = ""
			}
		}
		if *localBundle != "" {
			if *link != "" || *linkFile != "" || *ca != "" {
				log.Fatal("local-bundle cannot be combined with link, link-file or ca-cert")
			}
			var bundleErr error
			*linkFile, *ca, bundleErr = profile.LocalBundle(*localBundle)
			if bundleErr != nil {
				log.Fatal(bundleErr)
			}
		}
		if err := tun.validate(); err != nil {
			log.Fatal(err)
		}
		if tun.device != "" && (*eventsJSON || *allowPublicSOCKS || os.Getenv("VETROFF_SOCKS_USER") != "" || os.Getenv("VETROFF_SOCKS_PASSWORD") != "") {
			log.Fatal("TUN bridge requires private unauthenticated SOCKS and does not support --events-json")
		}
		if *stdinEOF && *linkFile == "-" {
			log.Fatal("stdin shutdown requires a separate connection file")
		}
		wirePolicy, err := contract.ParseProtocolPolicy(*protocolPolicy)
		if err != nil {
			log.Fatal(err)
		}
		if *link != "" || *linkFile != "" {
			if *link != "" && *linkFile != "" {
				log.Fatal(i18n.Text("choose either --link or --link-file"))
			}
			conflict := false
			fs.Visit(func(f *flag.Flag) {
				switch f.Name {
				case "tcp-congestion", "quic-congestion", "tun-device", "tun-helper", "tun-mtu", "events-json", "shutdown-on-stdin-eof", "listen", "ca-cert", "local-bundle", "lang", "link", "link-file", "enable-udp", "udp-stream", "udp-multi-node", "max-connections", "h2-receive-profile", "tls-client-profile", "bond-lanes", "quic-backend", "h3-fallback", "quic-handshake-timeout", "engine", "necko-bundle", "browser-profile", "engine-status-interval", "node-pins-file", "socks-allow-lan", "bond-route", "bond-adaptive", "bond-autotune", "bond-traffic", "bond-metrics-interval", "node-status-interval":
				case "out", "qr-out":
					if os.Args[1] != "share" {
						conflict = true
					}
				default:
					conflict = true
				}
			})
			if conflict {
				log.Fatal(i18n.Text("connection link cannot be combined with connection-setting flags"))
			}
			var imported profile.Config
			var importErr error
			if *link != "" {
				imported, importErr = profile.Decode(*link)
			} else if *linkFile == "-" {
				imported, importErr = profile.Read(os.Stdin)
			} else {
				imported, importErr = profile.ReadSecretFile(*linkFile)
			}
			if importErr != nil {
				log.Fatal(importErr)
			}
			if imported.Reality != nil {
				if *ca != "" || *nodePinsFile != "" || *localBundle != "" {
					log.Fatal("REALITY cannot use CA or node pin overrides")
				}
				inlineReality = imported.Reality
			}
			if imported.BrowserProfile != "" {
				if *browserProfile != "" && browserprofile.Canonical(*browserProfile) != imported.BrowserProfile {
					log.Fatal("browser profile conflicts with link")
				}
				*browserProfile = imported.BrowserProfile
			}
			user, password = imported.Username, imported.Password
			*server = imported.Servers[0]
			fallbacks = serverURLs(imported.Servers[1:])
			*tlsBackend = imported.TLSBackend
			*nativeTransport = imported.Transport
			*xhttpPath, *xhttpHost = imported.XHTTPPath, imported.XHTTPHost
			*sni, *pin, *encryption = imported.SNI, imported.PinSHA256, imported.Encryption
			*balance = imported.Balance
			*bonded = imported.Bond
			if imported.BondUDP && !explicit["enable-udp"] {
				*enableUDP = true
				if !explicit["udp-stream"] {
					*udpStream = true
				}
			}
			if imported.H3Fallback != "" {
				if explicit["h3-fallback"] && *h3Fallback != imported.H3Fallback {
					log.Fatal("H3 fallback conflicts with link")
				}
				*h3Fallback = imported.H3Fallback
			}
			*discover = imported.Discover
			*bondPipeline = imported.Pipeline
			*padding = imported.Padding
			*adaptivePadding = imported.AdaptivePadding
			probeKey = imported.ProbeKey
			*adaptiveFragmentation = imported.AdaptiveFragmentation
			*trafficShaping = imported.TrafficShaping
			*timingJitter, importErr = stealth.ParseTimingJitter(imported.TimingJitter, imported.AdaptivePadding)
			if importErr != nil {
				log.Fatal(importErr)
			}
			*connectTimeout, _ = time.ParseDuration(imported.ConnectTimeout)
			*attemptTimeout, _ = time.ParseDuration(imported.AttemptTimeout)
			wirePolicy = imported.ProtocolPolicy
		}
		if *nativeTransport == "vat" {
			if (explicit["bond"] && !*bonded) || *bondLanes || (explicit["h3-fallback"] && *h3Fallback != "h2") {
				log.Fatal(i18n.Text("VAT requires Bond records and HTTP/2 recovery"))
			}
			*bonded, *bondAdaptive, *bondAutoTune = true, true, true
			*h3Fallback = "h2"
			if !explicit["quic-backend"] {
				*quicBackend = ""
			}
		}

		if err := stealth.ValidateTimingJitter(*timingJitter, *adaptivePadding); err != nil {
			log.Fatal(err)
		}
		if err := stealth.ValidateFragmentation(*adaptiveFragmentation, *adaptivePadding); err != nil {
			log.Fatal(err)
		}
		if err := stealth.ValidateTrafficShaping(*trafficShaping, *adaptivePadding); err != nil {
			log.Fatal(err)
		}
		if err := stealth.ValidateProbeKey(probeKey, wirePolicy == contract.ProtocolStrict); err != nil {
			log.Fatal(err)
		}
		if wirePolicy == contract.ProtocolStrict && (*bonded || *discover) {
			log.Fatal("strict protocol policy is not supported with bond/discovery")
		}
		if os.Args[1] == "share" {
			if user == "" || password == "" {
				log.Fatal(i18n.Text("set VETROFF_USER and VETROFF_PASSWORD (nonempty)"))
			}
			if *realityFile != "" {
				identity, err := reality.ReadClientConfig(*realityFile)
				if err != nil {
					log.Fatal(reality.ErrConfig)
				}
				inlineReality = identity
			}
			if *browserProfile == "none" {
				*browserProfile = ""
			}
			if *enableUDP && !*bonded {
				log.Fatal("share --enable-udp requires Bond")
			}
			shared := profile.Config{BondUDP: *enableUDP, H3Fallback: *h3Fallback, ProtocolPolicy: wirePolicy, Reality: inlineReality, BrowserProfile: *browserProfile, Servers: append([]string{*server}, fallbacks...), Username: user, Password: password, TLSBackend: *tlsBackend, Transport: *nativeTransport, XHTTPPath: *xhttpPath, XHTTPHost: *xhttpHost, SNI: *sni, PinSHA256: *pin, Encryption: *encryption, Balance: *balance, Bond: *bonded, Discover: *discover, Pipeline: *bondPipeline, Padding: *padding, AdaptivePadding: *adaptivePadding, ProbeKey: probeKey, AdaptiveFragmentation: *adaptiveFragmentation, TrafficShaping: *trafficShaping, TimingJitter: stealth.FormatTimingJitter(*timingJitter), ConnectTimeout: connectTimeout.String(), AttemptTimeout: attemptTimeout.String()}
			shared.SelectVersion()
			exported, err := profile.Encode(shared)
			if err != nil {
				log.Fatal(err)
			}
			if *qrOut != "" {
				if *qrOut == *shareOut {
					log.Fatal("QR and link destinations must differ")
				}
				if err := profile.WriteQRCode(*qrOut, exported); err != nil {
					log.Fatal(err)
				}
				fmt.Println("private connection QR saved")
			}
			if *shareOut != "" {
				if err := profile.WriteSecretFile(*shareOut, exported); err != nil {
					log.Fatal(err)
				}
				fmt.Println("private connection link saved")
			} else if *qrOut == "" {
				fmt.Println(exported)
			}
			return
		}
		if user == "" || password == "" {
			log.Fatal(i18n.Text("set VETROFF_USER and VETROFF_PASSWORD (nonempty)"))
		}
		if *encryption != "tls13" {
			log.Fatal(i18n.Text("unsupported encryption (use tls13)"))
		}
		if *maxConnections <= 0 || *maxConnections > 65536 {
			log.Fatal(i18n.Text("invalid connection limit"))
		}
		if *attemptTimeout <= 0 {
			log.Fatal(i18n.Text("--fallback-attempt-timeout must be positive"))
		}
		if *connectTimeout <= 0 {
			log.Fatal(i18n.Text("--connect-timeout must be positive"))
		}
		if *udpStream && !*enableUDP {
			log.Fatal("--udp-stream requires --enable-udp")
		}
		if *udpMultiNode && (!*enableUDP || !*udpStream || *bonded || *discover || len(fallbacks) == 0) {
			log.Fatal("--udp-multi-node requires --enable-udp --udp-stream and at least two explicit trusted servers, without --bond or --discover")
		}
		if *engineStatusInterval < 0 || (*engineStatusInterval > 0 && *engineStatusInterval < time.Second) {
			log.Fatal("--engine-status-interval must be 0 or at least 1s")
		}
		if *nodeStatusInterval < 0 || (*nodeStatusInterval > 0 && *nodeStatusInterval < time.Second) {
			log.Fatal("--node-status-interval must be 0 or at least 1s")
		}
		if *bondRoute != "" && *bondRoute != "builtin" && *bondRoute != "smart" {
			log.Fatal("--bond-route must be builtin or smart")
		}
		if *bondMetricsInterval < 0 || (*bondMetricsInterval > 0 && *bondMetricsInterval < time.Second) {
			log.Fatal("--bond-metrics-interval must be 0 or at least 1s")
		}
		if *bondMetricsInterval > 0 && !*bonded {
			log.Fatal("--bond-metrics-interval requires --bond")
		}
		switch *bondTraffic {
		case "builtin":
		case "auto", "latency", "throughput":
			if !*bonded || !*bondAdaptive {
				log.Fatal("--bond-traffic requires --bond --bond-adaptive")
			}
		default:
			log.Fatal("--bond-traffic must be builtin, auto, latency, or throughput")
		}
		if *bondAutoTune && (!*bonded || !*bondAdaptive) {
			log.Fatal("--bond-autotune requires --bond --bond-adaptive")
		}
		if *bondAdaptive && !*bonded {
			log.Fatal("--bond-adaptive requires --bond")
		}
		if *bondRoute == "smart" && (!*bonded || !*discover) {
			log.Fatal("--bond-route smart requires --bond --discover")
		}
		if *bonded && *balance == "adaptive" {
			log.Fatal("--balance adaptive is not supported with --bond; bond has its own scheduler")
		}
		if *bondLanes && !*bonded {
			log.Fatal(i18n.Text("bond lanes require --bond"))
		}
		if *discover && !*bonded {
			log.Fatal(i18n.Text("cluster discovery requires --bond"))
		}
		ctx, stopProcess := processContext()
		defer stopProcess()
		shutdownOnEOF(*stdinEOF, stopProcess)
		client, err := tunnel.NewClient(*server, user, password, *ca)
		if err != nil {
			log.Fatal(err)
		}
		client.RequireProtocolNegotiation = wirePolicy == contract.ProtocolStrict
		failClient := func(v ...any) { client.Close(); log.Fatal(v...) }
		intent := transportengine.Config{
			TCPCongestion: *tcpCC, QUICCongestion: *quicCC,
			Reality: inlineReality, RealityFile: *realityFile,
			Engine: *engine, Transport: *nativeTransport, NeckoBundle: *neckoBundle,
			BrowserProfile:    *browserProfile,
			AutoNeckoExcluded: (wirePolicy == contract.ProtocolStrict || !*bonded && (*padding || *adaptivePadding)) && !transportengine.NativeHTTPHeaders(*nativeTransport),
			TLSBackend:        *tlsBackend, QUICBackend: *quicBackend,
			H3Fallback: *h3Fallback, QUICHandshakeTimeout: *quicTimeout,
			TLSClientProfile: *tlsProfile, HTTP2ReceiveProfile: *h2Profile,
		}
		if *engine == "necko" {
			if !explicit["quic-backend"] {
				intent.QUICBackend = ""
			}
			if *neckoBundle == "" {
				exe, e := os.Executable()
				if e != nil {
					failClient(e)
				}
				intent.NeckoBundle = filepath.Dir(exe)
			}
		}
		if inlineReality != nil || *engine == "mozilla" || *engine == "auto" || browserprofile.IsFirefox(*browserProfile) {
			// A connection link pins a server-selected carrier; do not
			// overwrite it with speculative H3 discovery.
			if *realityFile == "" && !browserprofile.IsFirefox(*browserProfile) && *engine == "mozilla" && !explicit["transport"] && *link == "" && *linkFile == "" {
				intent.Transport = "auto"
			}
			if !explicit["quic-backend"] {
				intent.QUICBackend = ""
			}
		}
		plan, err := transportengine.Resolve(intent)
		if err != nil {
			failClient(i18n.Text(err.Error()))
		}
		if err := plan.Apply(client, *sni, *pin); err != nil {
			failClient(i18n.Text(err.Error()))
		}
		if err := client.SetXHTTPSettings(*xhttpPath, *xhttpHost); err != nil {
			failClient(err)
		}
		client.MaxConnections = *maxConnections
		client.SOCKSUsername = os.Getenv("VETROFF_SOCKS_USER")
		client.SOCKSPassword = os.Getenv("VETROFF_SOCKS_PASSWORD")
		if err := client.ValidateSOCKSAuth(); err != nil {
			failClient(err)
		}
		client.EnableUDP = *enableUDP
		client.UDPStreaming = *udpStream
		client.UDPMultiNode = *udpMultiNode
		if err := client.SetFallbackServers(fallbacks); err != nil {
			failClient(err)
		}
		if err := client.SetBalance(*balance); err != nil {
			failClient(err)
		}
		if *nodePinsFile != "" {
			if *discover {
				failClient("--node-pins-file requires explicit configured nodes; use verified discovery identity policies for --discover")
			}
			if err := client.SetNodePinsFile(*nodePinsFile); err != nil {
				failClient(err)
			}
		}
		client.AllowPublicSOCKS = *allowPublicSOCKS
		client.FallbackAttemptTimeout = *attemptTimeout
		client.ConnectTimeout = *connectTimeout
		client.Padding = *padding
		client.AdaptivePadding = *adaptivePadding
		client.ProbeKey = probeKey
		client.AdaptiveFragmentation = *adaptiveFragmentation
		client.TrafficShaping = *trafficShaping
		client.TimingJitter = *timingJitter
		switch *bondPipeline {
		case "auto":
		case "4":
			client.BondPipeline = 4
		case "8":
			client.BondPipeline = 8
		default:
			failClient(i18n.Text("bond pipeline must be auto, 4 or 8"))
		}
		client.BondLanes = *bondLanes
		client.BondRoute = *bondRoute
		client.BondAdaptive = *bondAdaptive
		client.BondAutoTune = *bondAutoTune
		client.BondTraffic = *bondTraffic
		if *bonded {
			var err error
			if *discover {
				err = client.EnableBondDiscovery(ctx)
			} else {
				err = client.EnableBond()
			}
			if err != nil {
				failClient(err)
			}
		}
		defer client.Close()
		if *engineStatusInterval > 0 {
			ticker := time.NewTicker(*engineStatusInterval)
			defer ticker.Stop()
			done := make(chan struct{})
			defer close(done)
			go func() {
				for {
					select {
					case <-done:
						return
					case <-ticker.C:
						if data, err := json.Marshal(client.TransportStatus()); err == nil {
							log.Printf("engine_status=%s", data)
						}
					}
				}
			}()
		}
		if *nodeStatusInterval > 0 {
			ticker := time.NewTicker(*nodeStatusInterval)
			defer ticker.Stop()
			done := make(chan struct{})
			defer close(done)
			go func() {
				for {
					select {
					case <-done:
						return
					case <-ticker.C:
						if data, err := json.Marshal(client.NodeStatus()); err == nil {
							log.Printf("node_status=%s", data)
						}
					}
				}
			}()
		}
		if *bondMetricsInterval > 0 {
			ticker := time.NewTicker(*bondMetricsInterval)
			defer ticker.Stop()
			done := make(chan struct{})
			defer close(done)
			go func() {
				for {
					select {
					case <-done:
						return
					case <-ticker.C:
						if data, err := json.Marshal(client.BondMetrics()); err == nil {
							log.Printf("bond_metrics=%s", data)
						}
					}
				}
			}()
		}
		if err := client.Prepare(ctx); err != nil {
			failClient(err)
		}
		listener, err := net.Listen("tcp", *listen)
		if err != nil {
			failClient(err)
		}
		defer listener.Close()
		if addr, ok := listener.Addr().(*net.TCPAddr); !ok || !addr.IP.IsLoopback() {
			if !client.AllowPublicSOCKS || client.SOCKSUsername == "" {
				failClient("non-loopback SOCKS5 requires explicit --socks-allow-lan plus VETROFF_SOCKS_USER/PASSWORD; SOCKS5 passwords are plaintext on the local network")
			}
		}
		log.Printf(i18n.Text("SOCKS5 listener: %s"), listener.Addr())
		if err := emitProcessEvent(*eventsJSON, processEvent{Sequence: 1, Type: "ready", Role: "client", TCPListen: listener.Addr().String()}); err != nil {
			failClient("process event output failed")
		}
		var serveErr error
		if tun.device != "" {
			serveErr = tun.run(ctx, listener.Addr(), func(runCtx context.Context) error {
				return client.ServeContext(runCtx, listener)
			})
		} else {
			serveErr = client.ServeContext(ctx, listener)
		}
		client.Close()
		outcome := "shutdown"
		if serveErr != nil {
			outcome = "serve_failed"
		}
		if err := emitProcessEvent(*eventsJSON, processEvent{Sequence: 2, Type: "stopped", Role: "client", Outcome: outcome}); err != nil {
			failClient("process event output failed")
		}
		if serveErr != nil {
			failClient(serveErr)
		}
		return
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, i18n.Text("usage: vetroff <version|congestion|init-tls|reality-keygen|setup|server|client|share|cluster-add|access|check-config|doctor> [flags] (credentials: environment or vetroff link)"))
	os.Exit(2)
}

type serverURLs []string

func (s *serverURLs) String() string         { return strings.Join(*s, ",") }
func (s *serverURLs) Set(value string) error { *s = append(*s, value); return nil }
