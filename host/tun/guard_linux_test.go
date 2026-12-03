//go:build linux && !android

package main

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestGuardScript(t *testing.T) {
	p := testPlan(t)
	script, err := guardScript(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		"create table inet vetroff_guard_1000",
		"type filter hook output priority 100; policy accept;",
		"meta skuid 1000 oifname != \"vetroff0\" counter drop",
	} {
		if !strings.Contains(script, fragment) {
			t.Errorf("missing %q", fragment)
		}
	}
	p.device = "bad\"; flush ruleset"
	if _, err := guardScript(p); err == nil {
		t.Fatal("accepted invalid device")
	}
}

func TestGuardLifecycle(t *testing.T) {
	p := testPlan(t)
	var calls []string
	nft := func(ctx context.Context, script string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if strings.HasPrefix(script, "create table") {
			calls = append(calls, "guard")
		} else {
			calls = append(calls, "release")
		}
		return nil
	}
	ip := func(ctx context.Context, args ...string) (string, error) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		calls = append(calls, args[2])
		return "", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cleanup, err := guardedRoutes(ctx, p, ip, nft)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	want := []string{"guard", "add", "add", "add", "add", "del", "del", "del", "del", "release"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("got %v, want %v", calls, want)
	}
}

func TestGuardRetainedOnFailure(t *testing.T) {
	p := testPlan(t)
	for _, failOn := range []string{"add", "del"} {
		calls := 0
		nft := func(context.Context, string) error {
			calls++
			return nil
		}
		ip := func(_ context.Context, args ...string) (string, error) {
			if args[2] == failOn {
				return "", errors.New("simulated failure")
			}
			return "", nil
		}
		cleanup, err := guardedRoutes(context.Background(), p, ip, nft)
		if failOn == "del" && err == nil {
			err = cleanup()
		}
		if err == nil || !strings.Contains(err.Error(), "kill switch retained") || calls != 1 {
			t.Fatalf("failure %s: error %v, nft calls %d", failOn, err, calls)
		}
	}
}

// Run only in a dedicated network namespace with CAP_NET_ADMIN.
func TestGuardNFTNamespace(t *testing.T) {
	if os.Getenv("VETROFF_TUN_NFT_TEST") != "1" {
		t.Skip("requires isolated network namespace")
	}
	p := testPlan(t)
	nft, err := systemNFT()
	if err != nil {
		t.Fatal(err)
	}
	script, err := guardScript(p)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := nft(ctx, script); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := releaseGuard(p, nft); err != nil {
			t.Error(err)
		}
	})
	if err := nft(ctx, script); err == nil {
		t.Fatal("existing guard was not rejected")
	}
}
