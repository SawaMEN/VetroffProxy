package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/host/tun/engine"
	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
	"github.com/SawaMEN/VetroffProxy/host/tun/wintunhost"
)

func readWindowsLink(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("connection file must be regular")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot open connection file")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return "", errors.New("connection file changed")
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return "", errors.New("cannot read connection file")
	}
	return strings.TrimSpace(string(data)), nil
}

func runWindows(ctx context.Context, args []string) (result error) {
	fs := flag.NewFlagSet("vetroff-tun", flag.ContinueOnError)
	name := fs.String("device", "VetrOFF TUN", "Wintun interface name")
	mtu := fs.Int("mtu", 1500, "packet engine MTU (configure matching interface MTU)")
	linkFile := fs.String("link-file", "", "private connection file with restricted Windows ACL")
	ca := fs.String("ca-cert", "", "additional trusted CA PEM")
	tcpOnly := fs.Bool("tcp-only", false, "disable UDP forwarding")
	dns4 := fs.String("dns4", "", "remote IPv4 resolver")
	dns6 := fs.String("dns6", "", "remote IPv6 resolver")
	outbound := fs.String("outbound-interface", "", "bind Go HTTP/2 carrier sockets to an existing physical interface")
	defaultRoutes := fs.Bool("default-routes", false, "experimental IPv4/IPv6 default-route capture; existing specific routes still win")
	systemDNS := fs.Bool("system-dns", false, "opt-in system DNS configuration; requires both resolver addresses")
	guard := fs.Bool("experimental-egress-guard", false, "experimental firewall restrictions; not a crash-proof kill switch")
	var routes routing.Plan
	fs.Var(&routes, "route", "explicit CIDR to capture (repeatable; numeric upstreams only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *linkFile == "" {
		return errors.New("--link-file is required; unexpected positional arguments are not allowed")
	}
	if *mtu < 1280 || *mtu > 9000 {
		return errors.New("MTU must be 1280..9000")
	}
	var err error
	routes, err = routes.DefaultCapture(*outbound, *defaultRoutes)
	if err != nil {
		return err
	}
	if *guard && (!*defaultRoutes || !*systemDNS) {
		return errors.New("experimental egress guard requires --default-routes and --system-dns")
	}
	if *defaultRoutes && *tcpOnly {
		return errors.New("default-route capture requires UDP support")
	}
	dns, err := engine.ParseDNS(*dns4, *dns6)
	if err != nil {
		return err
	}
	dnsSettings, err := routing.ValidateSystemDNS(*systemDNS, *defaultRoutes, *dns4, *dns6)
	if err != nil {
		return err
	}
	link, err := readWindowsLink(*linkFile)
	if err != nil {
		return err
	}
	cfg, err := vetroff.ClientConfigFromLink(link)
	if err != nil {
		return errors.New("invalid connection profile")
	}
	var endpoints []netip.AddrPort
	if *outbound == "" {
		if err := routes.ValidateEndpoints(cfg.ServerURL, cfg.FallbackServers, cfg.Bond); err != nil {
			return err
		}
	} else {
		if cfg.Transport == "h3-connect" || cfg.Transport == "h3-post" || cfg.Transport == "vat" {
			return errors.New("--outbound-interface currently supports only TCP outer transports (h2-connect, h2-post, wss, xhttp)")
		}
		if strings.EqualFold(*outbound, *name) {
			return errors.New("outbound interface must not be the TUN")
		}
		index, err := routing.InterfaceIndex(*outbound)
		if err != nil {
			return err
		}
		dial, err := routing.PrepareOuter(ctx, cfg.ServerURL, cfg.FallbackServers, net.DefaultResolver.LookupNetIP, routing.CheckedBoundDialer(*outbound, index, routing.BoundDialer(index)), func(pinned []netip.AddrPort) { endpoints = pinned })
		if err != nil {
			return err
		}
		cfg.OuterDialContext = dial
	}
	if *defaultRoutes && !cfg.EnableUDP {
		return errors.New("default-route capture requires a UDP-capable profile")
	}
	if err := routes.CheckAddresses(); err != nil {
		return err
	}
	cfg.CACertFile = *ca
	if *tcpOnly {
		cfg.EnableUDP = false
		cfg.UDPStreaming = false
	}
	client, err := vetroff.NewClient(cfg)
	if err != nil {
		return errors.New("cannot initialize VetroffProxy client")
	}
	defer client.Close()
	if len(routes) != 0 {
		if _, err := net.InterfaceByName(*name); err == nil {
			return errors.New("managed routes require a fresh Wintun adapter name")
		}
	}
	device, err := wintunhost.Open(*name)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, device.Close()) }()
	if *guard {
		cleanup, err := device.Guard(ctx, *name, *outbound, endpoints)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, cleanup()) }()
		log.Print("experimental egress guard active; existing flows and crash behavior are not guaranteed")
	}
	return engine.ServePackets(ctx, device, uint32(*mtu), client, cfg.EnableUDP, dns, func(ctx context.Context) (func() error, error) {
		if *defaultRoutes {
			log.Print("experimental default-route capture: specific routes may bypass TUN; no kill switch or DNS leak guarantee")
		}
		if len(routes) != 0 {
			if dnsSettings.Enabled() {
				return routing.ActivateDNS(ctx, func(ctx context.Context) (func() error, error) {
					return device.Configure(ctx, *name, *mtu, routes)
				}, func(ctx context.Context) (func() error, error) {
					return device.ConfigureDNS(ctx, *name, dnsSettings)
				})
			}
			return device.Configure(ctx, *name, *mtu, routes)
		}
		log.Print(fmt.Sprintf("Wintun adapter %q created; configure addresses and test routes manually", *name))
		return func() error { return nil }, nil
	})
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if err := runWindows(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Print(err)
		os.Exit(1)
	}
}
