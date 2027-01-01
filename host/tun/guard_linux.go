//go:build linux && !android

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

type nftRunner func(context.Context, string) error

func systemNFT() (nftRunner, error) {
	var binary string
	for _, path := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"} {
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			binary = path
			break
		}
	}
	if binary == "" {
		return nil, errors.New("nftables is required for --kill-switch")
	}
	return func(ctx context.Context, script string) error {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "-f", "-")
		cmd.Env = []string{"LANG=C", "LC_ALL=C"}
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("nftables transaction: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}, nil
}

// One exclusive table per managed UID prevents a second instance from
// silently taking over an existing guard. A single nft batch is atomic.
func guardTable(p routePlan) string {
	return "vetroff_guard_" + strconv.FormatInt(p.uid, 10)
}

func guardScript(p routePlan) (string, error) {
	if p.uid < 1 || p.uid >= 4294967295 || !validName.MatchString(p.device) || p.device == "lo" {
		return "", errors.New("invalid kill-switch identity")
	}
	table := guardTable(p)
	return fmt.Sprintf("create table inet %s\n"+
		"add chain inet %s output { type filter hook output priority 100; policy accept; }\n"+
		"add rule inet %s output meta skuid %d oifname \"lo\" accept\n"+
		"add rule inet %s output meta skuid %d oifname != %q counter drop\n",
		table, table, table, p.uid, table, p.uid, p.device), nil
}

func guardRecovery(p routePlan) string {
	return "sudo nft delete table inet " + guardTable(p)
}

func releaseGuard(p routePlan, run nftRunner) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := run(ctx, "delete table inet "+guardTable(p)+"\n"); err != nil {
		return fmt.Errorf("cannot remove kill switch; inspect with nft list tables; recovery: %s: %w", guardRecovery(p), err)
	}
	return nil
}

// Activate the guard before adding any policy routes. On uncertain routing
// rollback or process failure the guard deliberately remains installed.
// Only normal, successful route cleanup releases it.
func guardedRoutes(ctx context.Context, p routePlan, runIP ipRunner, runNFT nftRunner) (func() error, error) {
	script, err := guardScript(p)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := runNFT(ctx, script); err != nil {
		return nil, fmt.Errorf("kill-switch activation failed; inspect table %s (do not delete another instance's guard): %w", guardTable(p), err)
	}
	cleanupRoutes, err := applyRoutes(ctx, runIP, p.operations())
	if err != nil {
		return nil, fmt.Errorf("routing activation failed; kill switch retained; inspect routes before recovery: %s: %w", guardRecovery(p), err)
	}
	var once sync.Once
	var cleanupErr error
	return func() error {
		once.Do(func() {
			if err := cleanupRoutes(); err != nil {
				cleanupErr = fmt.Errorf("route cleanup failed; kill switch retained; inspect routes before recovery: %s: %w", guardRecovery(p), err)
				return
			}
			cleanupErr = releaseGuard(p, runNFT)
		})
		return cleanupErr
	}, nil
}
