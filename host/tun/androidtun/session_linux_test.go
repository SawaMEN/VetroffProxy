//go:build linux

package androidtun

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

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

func TestUnexpectedWorkerExitIsFailure(t *testing.T) {
	exit := make(chan struct{})
	s, err := launch(nil, func(ctx context.Context, ready func(context.Context) (func() error, error)) error {
		if _, err := ready(ctx); err != nil {
			return err
		}
		<-exit
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.State() != "running" {
		t.Fatal("worker not running")
	}
	close(exit)
	if !s.wait(time.Second) || s.State() != "failed" || s.Running() || s.LastError() == "" {
		t.Fatal("unexpected clean exit not reported as failure")
	}
	if err := s.Stop(); err != nil || s.State() != "failed" {
		t.Fatal("stop erased failure")
	}
}

func TestStoppingUntilCleanupJoins(t *testing.T) {
	cleaning := make(chan struct{})
	release := make(chan struct{})
	s, err := launch(nil, func(ctx context.Context, ready func(context.Context) (func() error, error)) error {
		if _, err := ready(ctx); err != nil {
			return err
		}
		<-ctx.Done()
		close(cleaning)
		<-release
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		_ = s.Stop()
	}()
	done := make(chan error, 1)
	go func() { done <- s.Stop() }()
	select {
	case <-cleaning:
	case <-time.After(time.Second):
		t.Fatal("shutdown not requested")
	}
	if s.State() != "stopping" || s.Running() {
		t.Fatal("cleanup advertised as running")
	}
	if err := s.NotifyNetworkChange(); err == nil {
		t.Fatal("accepted network change during shutdown")
	}
	close(release)
	select {
	case err := <-done:
		if err != nil || s.State() != "stopped" {
			t.Fatal("shutdown did not join")
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown did not return")
	}
}

func TestStartupTimeoutJoinsCleanup(t *testing.T) {
	cleaned := make(chan struct{})
	s, err := launchWithTimeouts(nil, func(ctx context.Context, _ func(context.Context) (func() error, error)) error {
		<-ctx.Done()
		close(cleaned)
		return ctx.Err()
	}, 10*time.Millisecond, time.Second)
	if s != nil || err == nil || err.Error() != "TUN stack initialization timed out" {
		t.Fatalf("unexpected startup result: %v", err)
	}
	select {
	case <-cleaned:
	default:
		t.Fatal("startup timeout returned before cleanup")
	}
}

func TestStuckStartupRequiresProcessDisposal(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	s, err := launchWithTimeouts(nil, func(ctx context.Context, _ func(context.Context) (func() error, error)) error {
		<-ctx.Done()
		<-release
		return ctx.Err()
	}, 10*time.Millisecond, 10*time.Millisecond)
	if s != nil || err == nil || err.Error() != "TUN startup cleanup timed out; discard host process" {
		t.Fatalf("unexpected startup cleanup result: %v", err)
	}
}

func TestUninitializedSessionIsSafe(t *testing.T) {
	// Gomobile emits a public no-argument Java constructor for Session.
	// An object created that way must not panic or pretend to be running.
	var s Session
	if s.State() != "uninitialized" || s.Running() || s.StatusJSON() != "{}" || s.LastError() != "" {
		t.Fatal("invalid zero-value session state")
	}
	if err := s.NotifyNetworkChange(); err == nil {
		t.Fatal("uninitialized session accepted network change")
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
}
