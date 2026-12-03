package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// tunOptions supervises an independently installed Linux tun2socks process.
// It deliberately does not own routes, DNS, interface addresses or privileges.
type tunOptions struct {
	device string
	helper string
	mtu    int
}

func (t tunOptions) validate() error {
	if t.device == "" {
		if t.helper != "" || (t.mtu != 0 && t.mtu != 1500) {
			return errors.New("TUN options require --tun-device")
		}
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("TUN bridge currently supports Linux only")
	}
	if len(t.device) > 15 || t.device == "." || t.device == ".." {
		return errors.New("invalid Linux TUN device name")
	}
	for _, c := range t.device {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return errors.New("invalid Linux TUN device name")
		}
	}
	if !filepath.IsAbs(t.helper) {
		return errors.New("--tun-helper must be an absolute executable path")
	}
	info, err := os.Stat(t.helper)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("TUN helper is not an executable regular file")
	}
	if t.mtu < 1280 || t.mtu > 9000 {
		return errors.New("TUN MTU must be 1280..9000")
	}
	return nil
}

func (t tunOptions) args(addr net.Addr) ([]string, error) {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || !tcp.IP.Equal(net.IPv4(127, 0, 0, 1)) || tcp.Port < 1 || tcp.Port > 65535 {
		return nil, errors.New("TUN bridge requires a SOCKS listener on 127.0.0.1")
	}
	return []string{
		"-device", "tun://" + t.device,
		"-proxy", "socks5://" + tcp.String(),
		"-mtu", strconv.Itoa(t.mtu),
		"-loglevel", "error",
	}, nil
}

// run stops both components if either fails. The child receives neither
// connection credentials nor the caller's environment. No shell is invoked.
func (t tunOptions) run(parent context.Context, addr net.Addr, serve func(context.Context) error) error {
	if err := t.validate(); err != nil {
		return err
	}
	args, err := t.args(addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.helper, args...)
	cmd.Env = []string{"LANG=C"}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start TUN helper: %w", err)
	}

	helperDone, socksDone := make(chan error, 1), make(chan error, 1)
	go func() { helperDone <- cmd.Wait() }()
	go func() { socksDone <- serve(ctx) }()

	var failure error
	select {
	case <-parent.Done():
	case err := <-helperDone:
		helperDone = nil
		if parent.Err() == nil {
			if err == nil {
				failure = errors.New("TUN helper stopped unexpectedly")
			} else {
				failure = fmt.Errorf("TUN helper failed: %w", err)
			}
		}
	case err := <-socksDone:
		socksDone = nil
		if parent.Err() == nil {
			if err == nil {
				failure = errors.New("TUN SOCKS service stopped unexpectedly")
			} else {
				failure = err
			}
		}
	}
	cancel()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for helperDone != nil || socksDone != nil {
		select {
		case <-helperDone:
			helperDone = nil
		case <-socksDone:
			socksDone = nil
		case <-timer.C:
			return errors.New("TUN bridge shutdown timed out")
		}
	}
	return failure
}
