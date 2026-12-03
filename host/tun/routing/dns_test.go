package routing

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestSystemDNSValidation(t *testing.T) {
	if _, err := ValidateSystemDNS(true, false, "9.9.9.9", "2620:fe::fe"); err == nil {
		t.Fatal("enabled DNS without default routes")
	}
	for _, values := range [][2]string{{"", "2620:fe::fe"}, {"127.0.0.1", "2620:fe::fe"}, {"9.9.9.9", "::ffff:9.9.9.9"}, {"9.9.9.9", "fd00::1"}} {
		if _, err := ValidateSystemDNS(true, true, values[0], values[1]); err == nil {
			t.Fatal("accepted invalid DNS", values)
		}
	}
	d, err := ValidateSystemDNS(true, true, "9.9.9.9", "2620:fe::fe")
	if err != nil || !d.Enabled() {
		t.Fatal(d, err)
	}
	d, err = ValidateSystemDNS(false, false, "", "")
	if err != nil || d.Enabled() {
		t.Fatal(d, err)
	}
}

func TestDNSActivationOrder(t *testing.T) {
	var calls []string
	activate := func(name string, fail bool) func(context.Context) (func() error, error) {
		return func(context.Context) (func() error, error) {
			calls = append(calls, "+"+name)
			if fail {
				return nil, errors.New("failed")
			}
			return func() error {
				calls = append(calls, "-"+name)
				return nil
			}, nil
		}
	}
	if _, err := ActivateDNS(context.Background(), activate("routes", false), activate("dns", true)); err == nil {
		t.Fatal("expected failure")
	}
	if !reflect.DeepEqual(calls, []string{"+routes", "+dns", "-routes"}) {
		t.Fatal(calls)
	}
	calls = nil
	ctx, cancel := context.WithCancel(context.Background())
	cleanup, err := ActivateDNS(ctx, activate("routes", false), activate("dns", false))
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil || !reflect.DeepEqual(calls, []string{"+routes", "+dns", "-dns", "-routes"}) {
		t.Fatal(calls, err)
	}
}
