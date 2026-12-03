//go:build linux

package androidtun

import (
	"context"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDuplicateFD(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	dup, err := duplicateFD(int32(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if dup == int(r.Fd()) {
		t.Fatal("descriptor was not duplicated")
	}
	flags, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("descriptor lacks close-on-exec")
	}
	if err := unix.Close(dup); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Stat(); err != nil {
		t.Fatal("caller descriptor was closed")
	}
	if _, err := duplicateFD(-1); err == nil {
		t.Fatal("invalid descriptor accepted")
	}
}

func TestSessionLifecycle(t *testing.T) {
	s, err := launch(nil, func(ctx context.Context, ready func(context.Context) (func() error, error)) error {
		cleanup, err := ready(ctx)
		if err != nil {
			return err
		}
		defer cleanup()
		<-ctx.Done()
		return nil
	})
	if err != nil || !s.Running() {
		t.Fatalf("session did not start: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); err != nil || s.Running() || s.LastError() != "" {
		t.Fatal("session did not stop cleanly")
	}
}

func TestStartupFailure(t *testing.T) {
	s, err := launch(nil, func(context.Context, func(context.Context) (func() error, error)) error {
		return errors.New("private detail")
	})
	if s != nil || err == nil || err.Error() != "TUN stack initialization failed" {
		t.Fatalf("unexpected startup result: %v", err)
	}
}
