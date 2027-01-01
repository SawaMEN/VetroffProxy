//go:build darwin && !ios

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
	"syscall"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/host/tun/engine"
	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
	"github.com/SawaMEN/VetroffProxy/host/tun/utunhost"
	"golang.org/x/sys/unix"
)

func readDarwinLink(path string) (string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("cannot open private connection file")
	}
	f := os.NewFile(uintptr(fd), "connection")
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("connection file must be regular and owner-only")
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return "", errors.New("cannot read connection file")
	}
	return strings.TrimSpace(string(data)), nil
}

func runDarwin(ctx context.Context, args []string) (result error) {
	fs := flag.NewFlagSet("vetroff-tun", flag.ContinueOnError)
	name := fs.String("device", "utun", "utun for automatic allocation or utunN")
	mtu := fs.Int("mtu", 1500, "packet engine MTU (configure matching interface MTU)")
	linkFile := fs.String("link-file", "", "owner-only connection file")
	ca := fs.String("ca-cert", "", "additional trusted CA PEM")
	tcpOnly := fs.Bool("tcp-only", false, "disable UDP forwarding")
	dns4 := fs.String("dns4", "", "remote IPv4 resolver")
	dns6 := fs.String("dns6", "", "remote IPv6 resolver")
	outbound := fs.String("outbound-interface", "", "bind Go HTTP/2 carrier sockets to an existing physical interface")
	defaultRoutes := fs.Bool("default-routes", false, "experimental IPv4/IPv6 default-route capture; existing specific routes still win")
	systemDNS := fs.Bool("system-dns", false, "opt-in system DNS configuration; requires both resolver addresses")
	guard := fs.Bool("experimental-egress-guard", false, "experimental firewall restrictions; not a crash-proof kill switch")
	dnsService := fs.String("dns-service", "", "networksetup service mapped to outbound interface; required for system DNS")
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
	if *systemDNS != (*dnsService != "") {
		return errors.New("--system-dns and --dns-service must be specified together")
	}
	link, err := readDarwinLink(*linkFile)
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
	device, err := utunhost.Open(*name)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, device.Close()) }()
	if *guard {
		cleanup, err := device.Guard(ctx, *outbound, endpoints)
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
					return device.Configure(ctx, *mtu, routes)
				}, func(ctx context.Context) (func() error, error) {
					return device.ConfigureDNS(ctx, *outbound, *dnsService, dnsSettings)
				})
			}
			return device.Configure(ctx, *mtu, routes)
		}
		log.Print(fmt.Sprintf("utun adapter %q created; configure addresses, matching MTU and narrow test routes manually", device.Name()))
		return func() error { return nil }, nil
	})
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := runDarwin(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Print(err)
		os.Exit(1)
	}
}
