//go:build linux && !android

package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func testPlan(t *testing.T) routePlan {
	t.Helper()
	var prefixes routePrefixes
	for _, p := range []string{"0.0.0.0/0", "::/0"} {
		if err := prefixes.Set(p); err != nil {
			t.Fatal(err)
		}
	}
	return routePlan{device: "vetroff0", uid: 1000, table: 18221, priority: 18221, prefixes: prefixes}
}

func TestRouteValidation(t *testing.T) {
	plan := testPlan(t)
	if err := plan.validate(0, 0); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]int64{{1000, 1000}, {1001, 0}} {
		if err := plan.validate(pair[0], pair[1]); err == nil {
			t.Fatalf("accepted host UID pair %v", pair)
		}
	}
	plan.uid = 0
	if plan.validate(1001, 1001) == nil {
		t.Fatal("accepted root as application UID")
	}
	var prefixes routePrefixes
	if prefixes.Set("192.0.2.1/24") != nil || prefixes.Set("192.0.2.0/24") == nil || prefixes.Set("default") == nil {
		t.Fatal("prefix validation failed")
	}
}

func TestManagedRouteOrder(t *testing.T) {
	ops := testPlan(t).operations()
	if len(ops) != 4 {
		t.Fatalf("operations: %v", ops)
	}
	want := []string{
		"-4 route add table 18221 0.0.0.0/0 dev vetroff0 proto static",
		"-4 rule add pref 18221 uidrange 1000-1000 lookup 18221",
		"-6 route add table 18221 ::/0 dev vetroff0 proto static",
		"-6 rule add pref 18221 uidrange 1000-1000 lookup 18221",
	}
	for i, op := range ops {
		if strings.Join(op.add, " ") != want[i] {
			t.Fatalf("operation %d: %v", i, op.add)
		}
	}
}

func TestRouteRollback(t *testing.T) {
	ops := testPlan(t).operations()
	var calls []string
	run := func(_ context.Context, args ...string) (string, error) {
		call := strings.Join(args, " ")
		calls = append(calls, call)
		if call == strings.Join(ops[2].add, " ") {
			return "", errors.New("simulated failure")
		}
		return "", nil
	}
	if _, err := applyRoutes(context.Background(), run, ops); err == nil {
		t.Fatal("expected installation failure")
	}
	want := []string{
		strings.Join(ops[0].add, " "),
		strings.Join(ops[1].add, " "),
		strings.Join(ops[2].add, " "),
		strings.Join(ops[1].remove, " "),
		strings.Join(ops[0].remove, " "),
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls: %v", calls)
	}
}

func TestRouteCleanupAfterCancel(t *testing.T) {
	ops := testPlan(t).operations()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls []string
	run := func(ctx context.Context, args ...string) (string, error) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		calls = append(calls, strings.Join(args, " "))
		return "", nil
	}
	cleanup, err := applyRoutes(ctx, run, ops)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil || len(calls) != 8 {
		t.Fatalf("cleanup not idempotent: %v %v", calls, err)
	}
	for i, op := range ops {
		if calls[7-i] != strings.Join(op.remove, " ") {
			t.Fatal("wrong cleanup order")
		}
	}
}

func TestRouteTableConflict(t *testing.T) {
	plan := testPlan(t)
	for _, output := range []string{"18221: from all lookup main", "100: from all lookup 18221"} {
		run := func(_ context.Context, args ...string) (string, error) {
			if args[2] == "rule" {
				return output, nil
			}
			return "", nil
		}
		if plan.checkTables(context.Background(), run) == nil {
			t.Fatalf("accepted existing rule %q", output)
		}
	}
}
