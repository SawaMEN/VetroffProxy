package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testTunHelper(t *testing.T, script string) tunOptions {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux TUN bridge")
	}
	path := filepath.Join(t.TempDir(), "helper")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return tunOptions{device: "vetroff0", helper: path, mtu: 1500}
}

func TestTunOptions(t *testing.T) {
	opts := testTunHelper(t, "exit 0")
	if err := opts.validate(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../bad", "tun://x", ".", "..", "0123456789abcdef", "bad name"} {
		bad := opts
		bad.device = name
		if bad.validate() == nil {
			t.Errorf("accepted device %q", name)
		}
	}
	bad := opts
	bad.helper = "tun2socks"
	if bad.validate() == nil {
		t.Fatal("accepted relative helper")
	}
	bad = opts
	bad.mtu = 1279
	if bad.validate() == nil {
		t.Fatal("accepted invalid MTU")
	}
}

func TestTunArgs(t *testing.T) {
	opts := tunOptions{device: "vetroff0", mtu: 1500}
	got, err := opts.args(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080})
	want := []string{"-device", "tun://vetroff0", "-proxy", "socks5://127.0.0.1:1080", "-mtu", "1500", "-loglevel", "error"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("args = %v, %v", got, err)
	}
	for _, ip := range []net.IP{net.IPv4zero, net.IPv6loopback, net.IPv4(192, 0, 2, 1)} {
		if _, err := opts.args(&net.TCPAddr{IP: ip, Port: 1080}); err == nil {
			t.Errorf("accepted address %s", ip)
		}
	}
}

func TestTunHelperFailureStopsSOCKS(t *testing.T) {
	opts := testTunHelper(t, "exit 7")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stopped := make(chan struct{})
	err := opts.run(ctx, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}, func(ctx context.Context) error {
		<-ctx.Done()
		close(stopped)
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "TUN helper failed") {
		t.Fatalf("unexpected result: %v", err)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("SOCKS service was not stopped")
	}
}

func TestTunCancellation(t *testing.T) {
	opts := testTunHelper(t, "exec /bin/sleep 30")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := opts.run(ctx, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}, func(ctx context.Context) error {
		cancel()
		<-ctx.Done()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTunSOCKSFailure(t *testing.T) {
	opts := testTunHelper(t, "exec /bin/sleep 30")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := opts.run(ctx, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}, func(context.Context) error {
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "SOCKS service stopped") {
		t.Fatalf("unexpected result: %v", err)
	}
}
