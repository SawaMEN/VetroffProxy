package routing

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestPlan(t *testing.T) {
	var p Plan
	for _, value := range []string{"192.0.2.7/24", "2001:db8:1::/48"} {
		if err := p.Set(value); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"0.0.0.0/0", "::/0", "127.0.0.1/32", "198.18.255.2/32", "192.0.2.8/32", "ff00::/8", "fd76:6574:726f:6666::/64"} {
		if err := p.Set(value); err == nil {
			t.Fatalf("accepted unsafe route %s", value)
		}
	}
	if !p.HasIPv4() || !p.HasIPv6() || p.String() != "192.0.2.0/24,2001:db8:1::/48" {
		t.Fatal(p)
	}
	if err := p.ValidateEndpoints("https://203.0.113.1", []string{"https://[2001:db8:2::1]"}, false); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"https://192.0.2.1", "https://[2001:db8:1::1]", "https://example.com", "https://[::ffff:192.0.2.1]"} {
		if err := p.ValidateEndpoints(endpoint, nil, false); err == nil {
			t.Fatal("accepted", endpoint)
		}
	}
	if err := p.ValidateEndpoints("https://203.0.113.1", nil, true); err == nil {
		t.Fatal("accepted discovery-capable Bond")
	}
}

func TestDefaultCapture(t *testing.T) {
	var p Plan
	if _, err := p.DefaultCapture("", true); err == nil {
		t.Fatal("default capture without bound carrier")
	}
	full, err := p.DefaultCapture("Ethernet", true)
	if err != nil {
		t.Fatal(err)
	}
	if !full.HasIPv4() || !full.HasIPv6() || full.String() != "0.0.0.0/1,128.0.0.0/1,::/1,8000::/1" {
		t.Fatal(full)
	}
	if len(p) != 0 {
		t.Fatal("original plan changed")
	}
	if err := p.Set("192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.DefaultCapture("Ethernet", true); err == nil {
		t.Fatal("combined default and explicit capture")
	}
	unchanged, err := p.DefaultCapture("", false)
	if err != nil || unchanged.String() != p.String() {
		t.Fatal(unchanged, err)
	}
}

func TestRollbackAndCancellation(t *testing.T) {
	var calls []string
	op := func(name string, fail bool) Operation {
		return Operation{
			Add: func(context.Context) error {
				calls = append(calls, "+"+name)
				if fail {
					return errors.New("failure")
				}
				return nil
			},
			Remove: func(ctx context.Context) error {
				if ctx.Err() != nil {
					t.Fatal("canceled cleanup")
				}
				calls = append(calls, "-"+name)
				return nil
			},
		}
	}
	if _, err := Apply(context.Background(), []Operation{op("a", false), op("b", false), op("c", true)}); err == nil {
		t.Fatal("expected failure")
	}
	if !reflect.DeepEqual(calls, []string{"+a", "+b", "+c", "-b", "-a"}) {
		t.Fatal(calls)
	}
	calls = nil
	ctx, cancel := context.WithCancel(context.Background())
	cleanup, err := Apply(ctx, []Operation{op("a", false)})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil || !reflect.DeepEqual(calls, []string{"+a", "-a"}) {
		t.Fatal(calls, err)
	}
}
