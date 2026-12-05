package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

const fixtureToken = "0123456789abcdef0123456789abcdef"

func expectIPC(r io.Reader, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("unexpected IPC bytes")
	}
	return nil
}

func fixtureAuth(c net.Conn) error {
	if err := expectIPC(c, []byte{5, 1, 2}); err != nil {
		return err
	}
	if err := writeIPC(c, []byte{5, 2}); err != nil {
		return err
	}
	auth := append([]byte{1, 7}, "vetroff"...)
	auth = append(auth, 32)
	auth = append(auth, fixtureToken...)
	if err := expectIPC(c, auth); err != nil {
		return err
	}
	return writeIPC(c, []byte{1, 0})
}

func newNeckoFixture(t *testing.T, handler func(net.Conn) error) (*NeckoBackend, <-chan error) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	_ = listener.SetDeadline(time.Now().Add(5 * time.Second))
	backend, err := NewNeckoBackend(listener.Addr().(*net.TCPAddr).Port, fixtureToken, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	done := make(chan error, 1)
	go func() {
		c, err := listener.AcceptTCP()
		if err == nil {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			err = fixtureAuth(c)
			if err == nil {
				err = handler(c)
			}
		}
		done <- err
	}()
	return backend, done
}

func awaitFixture(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("IPC fixture timed out")
	}
}

func TestNeckoBackendTCP(t *testing.T) {
	b, done := newNeckoFixture(t, func(c net.Conn) error {
		if err := expectIPC(c, []byte{5, 1, 0, 1, 192, 0, 2, 1, 1, 187}); err != nil {
			return err
		}
		if err := writeIPC(c, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return err
		}
		data, err := io.ReadAll(c)
		if err != nil {
			return err
		}
		if string(data) != "test" {
			return errors.New("incorrect TCP payload")
		}
		return writeIPC(c, data)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := b.DialContext(ctx, "tcp", "192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if rejected, err := b.DialContext(ctx, "tcp", "192.0.2.2:443"); rejected != nil || !errors.Is(err, vetroff.ErrCapacity) {
		t.Fatalf("capacity rejection must return nil connection: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if err = writeIPC(c, []byte("test")); err != nil {
		t.Fatal(err)
	}
	if err = c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err = expectIPC(c, []byte("test")); err != nil {
		t.Fatal(err)
	}
	awaitFixture(t, done)
	_ = b.Close()
	if rejected, err := b.DialContext(ctx, "tcp", "192.0.2.1:443"); rejected != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed backend must return nil connection: %v", err)
	}
}

func TestNeckoBackendUDP(t *testing.T) {
	b, done := newNeckoFixture(t, func(c net.Conn) error {
		if err := expectIPC(c, []byte{5, 0xf1, 0, 0}); err != nil {
			return err
		}
		if err := writeIPC(c, []byte{5, 0, 0, 0}); err != nil {
			return err
		}
		wire, err := udpproto.ReadFrame(c)
		if err != nil {
			return err
		}
		return udpproto.WriteFrame(c, wire)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := b.OpenDatagrams(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	want := vetroff.Datagram{Address: "192.0.2.1:12345", Payload: []byte{0, 1, 0xff}}
	if err = stream.Send(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := stream.Receive(ctx)
	if err != nil || got.Address != want.Address || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("datagram mismatch: %v", err)
	}
	awaitFixture(t, done)
}

func TestNeckoBackendCancellationAndValidation(t *testing.T) {
	if _, err := NewNeckoBackend(1, "invalid", 1); err == nil {
		t.Fatal("accepted invalid token")
	}
	b, done := newNeckoFixture(t, func(c net.Conn) error {
		var data [1]byte
		_, err := c.Read(data[:])
		if err != io.EOF {
			return errors.New("setup socket was not canceled")
		}
		return nil
	})
	if _, err := b.DialContext(context.Background(), "tcp", "example.com:443"); err == nil {
		t.Fatal("accepted nonnumeric TUN destination")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("accepted canceled setup")
	}
	if err := b.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	awaitFixture(t, done)
}

func TestNeckoCloseJoinsPendingSetup(t *testing.T) {
	requested := make(chan struct{})
	b, done := newNeckoFixture(t, func(c net.Conn) error {
		if err := expectIPC(c, []byte{5, 1, 0, 1, 192, 0, 2, 1, 1, 187}); err != nil {
			return err
		}
		close(requested)
		var data [1]byte
		if _, err := c.Read(data[:]); err != io.EOF {
			return errors.New("pending socket not closed")
		}
		return nil
	})
	result := make(chan error, 1)
	go func() {
		c, err := b.DialContext(context.Background(), "tcp", "192.0.2.1:443")
		if c != nil {
			_ = c.Close()
		}
		result <- err
	}()
	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("setup not started")
	}
	stopped := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { stopped <- b.Close() }()
	}
	for i := 0; i < 2; i++ {
		select {
		case err := <-stopped:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("backend close did not join setup")
		}
	}
	b.mu.Lock()
	active := len(b.active)
	b.mu.Unlock()
	if active != 0 || len(b.slots) != 0 {
		t.Fatal("shutdown retained active sockets or capacity")
	}
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("shutdown reason: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pending setup not released")
	}
	awaitFixture(t, done)
}

func TestNeckoSetupReportsCallerCancellation(t *testing.T) {
	requested := make(chan struct{})
	b, done := newNeckoFixture(t, func(c net.Conn) error {
		if err := expectIPC(c, []byte{5, 1, 0, 1, 192, 0, 2, 1, 1, 187}); err != nil {
			return err
		}
		close(requested)
		var data [1]byte
		if _, err := c.Read(data[:]); err != io.EOF {
			return errors.New("canceled socket not closed")
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		c, err := b.DialContext(ctx, "tcp", "192.0.2.1:443")
		if c != nil {
			_ = c.Close()
		}
		result <- err
	}()
	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("setup not started")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation reason: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled setup not released")
	}
	if len(b.slots) != 0 {
		t.Fatal("canceled setup retained capacity")
	}
	awaitFixture(t, done)
}

func TestNeckoRejectedConnectReturnsNilInterface(t *testing.T) {
	b, done := newNeckoFixture(t, func(c net.Conn) error {
		if err := expectIPC(c, []byte{5, 1, 0, 1, 192, 0, 2, 1, 1, 187}); err != nil {
			return err
		}
		return writeIPC(c, []byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := b.DialContext(ctx, "tcp", "192.0.2.1:443")
	if conn != nil || err == nil {
		t.Fatalf("rejected CONNECT must return nil interface and error: %v", err)
	}
	if len(b.slots) != 0 {
		t.Fatal("rejected connection retained capacity")
	}
	awaitFixture(t, done)
}

func TestNeckoUDPRejectedCategory(t *testing.T) {
	b, done := newNeckoFixture(t, func(c net.Conn) error {
		if err := expectIPC(c, []byte{5, 0xf1, 0, 0}); err != nil {
			return err
		}
		return writeIPC(c, []byte{5, 1, 0, 0})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := b.OpenDatagrams(ctx)
	if stream != nil || !errors.Is(err, errNeckoUDPRejected) {
		t.Fatalf("expected categorized rejection: %v", err)
	}
	if len(b.slots) != 0 {
		t.Fatal("rejected UDP retained capacity")
	}
	awaitFixture(t, done)
}
