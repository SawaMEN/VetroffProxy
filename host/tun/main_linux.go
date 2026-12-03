//go:build linux && !android

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/host/tun/engine"
	"golang.org/x/sys/unix"
)

var validName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$`)

func validateDevice(name string, mtu int) error {
	if !validName.MatchString(name) || name == "lo" {
		return errors.New("invalid Linux TUN name")
	}
	if mtu < 1280 || mtu > 9000 {
		return errors.New("MTU must be 1280..9000")
	}
	return nil
}

// Open a TUN device with no extra packet information header. The caller owns fd.
func openDevice(name string) (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	ifr, err := unix.NewIfreq(name)
	if err == nil {
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func readLink(path string) (string, error) {
	// O_NOFOLLOW + fstat avoid symlink and check/use races. O_NONBLOCK avoids FIFO hangs.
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
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit {
		return "", errors.New("cannot read private connection file")
	}
	return strings.TrimSpace(string(raw)), nil
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("vetroff-tun", flag.ContinueOnError)
	name := fs.String("device", "vetroff0", "Linux TUN interface")
	mtu := fs.Int("mtu", 1500, "configured interface MTU")
	linkFile := fs.String("link-file", "", "private connection file")
	ca := fs.String("ca-cert", "", "additional trusted CA PEM")
	tcpOnly := fs.Bool("tcp-only", false, "disable UDP forwarding")
	var routes routePrefixes
	fs.Var(&routes, "route", "managed destination CIDR (repeatable; requires --route-uid)")
	routeUID := fs.Int64("route-uid", -1, "application UID to route; must differ from the host UID")
	routeTable := fs.Int("route-table", 18221, "dedicated routing table (10000..60000)")
	routePriority := fs.Int("route-priority", 18221, "dedicated policy rule priority (10000..30000)")
	killSwitch := fs.Bool("kill-switch", false, "block direct IP output for managed UID while active (persists on crash)")
	dns4 := fs.String("dns4", "", "remote IPv4 resolver for captured TCP/UDP port 53")
	dns6 := fs.String("dns6", "", "remote IPv6 resolver for captured TCP/UDP port 53")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *linkFile == "" {
		return errors.New("--link-file is required; unexpected positional arguments are not allowed")
	}
	if err := validateDevice(*name, *mtu); err != nil {
		return err
	}
	plan := routePlan{device: *name, uid: *routeUID, table: *routeTable, priority: *routePriority, prefixes: routes}
	if err := plan.validate(int64(os.Getuid()), int64(os.Geteuid())); err != nil {
		return err
	}
	if *killSwitch && len(plan.prefixes) == 0 {
		return errors.New("--kill-switch requires managed routes and --route-uid")
	}
	dns, err := engine.ParseDNS(*dns4, *dns6)
	if err != nil {
		return err
	}
	link, err := readLink(*linkFile)
	if err != nil {
		return err
	}
	cfg, err := vetroff.ClientConfigFromLink(link)
	if err != nil {
		return errors.New("invalid connection profile")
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
	fd, err := openDevice(*name)
	if err != nil {
		return fmt.Errorf("open TUN: %w", err)
	}
	defer unix.Close(fd)
	ifaceMTU, err := deviceMTU(*name)
	if err != nil {
		return err
	}
	if ifaceMTU != *mtu {
		return errors.New("TUN interface MTU differs from --mtu; configure interface first")
	}
	return engine.Serve(ctx, fd, uint32(*mtu), client, cfg.EnableUDP, dns, func(ctx context.Context) (func() error, error) {
		if len(plan.prefixes) == 0 {
			return func() error { return nil }, nil
		}
		runIP, err := systemIP()
		if err != nil {
			return nil, err
		}
		if !*killSwitch {
			return plan.install(ctx, runIP)
		}
		if err := plan.preflight(ctx, runIP); err != nil {
			return nil, err
		}
		runNFT, err := systemNFT()
		if err != nil {
			return nil, err
		}
		return guardedRoutes(ctx, plan, runIP, runNFT)
	})
}

func deviceMTU(name string) (int, error) {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(s)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return 0, err
	}
	if err := unix.IoctlIfreq(s, unix.SIOCGIFMTU, ifr); err != nil {
		return 0, err
	}
	return int(ifr.Uint32()), nil
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Print(err)
		os.Exit(1)
	}
}
