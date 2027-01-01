package access

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestMeteredConnSmallQuotaDoesNotDeadlockReadWrite(t *testing.T) {
	d := policy()
	d.Users[0].QuotaBytes = 64
	c := newTest(t, d, "")
	ctx, done := begin(t, c, "alice", secretA)
	defer done()

	clientEnd, serverEnd := net.Pipe()
	defer serverEnd.Close()
	conn, err := Dial(ctx, func(context.Context) (net.Conn, error) { return clientEnd, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Start a blocking Read with a large 32 KiB caller buffer while quota is only 64 bytes.
	// Speculative inflight reservation would starve Write and deadlock here.
	readDone := make(chan struct {
		n   int
		err error
	}, 1)
	go func() {
		buf := make([]byte, 32<<10)
		n, err := conn.Read(buf)
		readDone <- struct {
			n   int
			err error
		}{n, err}
	}()
	time.Sleep(15 * time.Millisecond)

	// Drain peer side asynchronously so net.Pipe Write can complete.
	peerRead := make(chan int, 1)
	go func() {
		buf := make([]byte, 64)
		n, _ := serverEnd.Read(buf)
		peerRead <- n
	}()

	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 40))
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("Write failed under concurrent blocking Read: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Write deadlocked behind blocking Read speculative quota reservation")
	}
	if n := <-peerRead; n != 40 {
		t.Fatalf("peer read %d bytes, want 40", n)
	}

	// Now deliver 24 bytes from peer (bringing total to exact 64-byte quota).
	if _, err := serverEnd.Write(make([]byte, 24)); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-readDone:
		if res.err != nil || res.n != 24 {
			t.Fatalf("Read got (%d, %v), want (24, nil)", res.n, res.err)
		}
	case <-time.After(time.Second):
		t.Fatal("Read did not complete")
	}

	// Any further byte must fail with ErrQuota (or ErrDenied once quota closes the grant).
	if _, err := conn.Write([]byte{1}); !errors.Is(err, ErrQuota) && !errors.Is(err, ErrDenied) {
		t.Fatalf("write past quota returned %v, want ErrQuota or ErrDenied", err)
	}
}

type mockUDPConn struct {
	writes atomic.Int64
	bytes  atomic.Int64
}

func (m *mockUDPConn) Read([]byte) (int, error) { return 0, errors.New("unused") }
func (m *mockUDPConn) Write(p []byte) (int, error) {
	m.writes.Add(1)
	m.bytes.Add(int64(len(p)))
	return len(p), nil
}
func (m *mockUDPConn) Close() error { return nil }
func (m *mockUDPConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
}
func (m *mockUDPConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}
func (m *mockUDPConn) SetDeadline(time.Time) error      { return nil }
func (m *mockUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockUDPConn) SetWriteDeadline(time.Time) error { return nil }

func TestMeteredPacketConnAtomicDatagram(t *testing.T) {
	d := policy()
	d.Users[0].QuotaBytes = 30
	c := newTest(t, d, "")
	ctx, done := begin(t, c, "alice", secretA)
	defer done()

	raw := &mockUDPConn{}
	pc, err := Dial(ctx, func(context.Context) (net.Conn, error) { return raw, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	if n, err := pc.Write(make([]byte, 20)); err != nil || n != 20 {
		t.Fatalf("first datagram failed: %d, %v", n, err)
	}
	// Remaining quota is 10 bytes; a 20-byte datagram must be rejected atomically, never truncated.
	if n, err := pc.Write(make([]byte, 20)); !errors.Is(err, ErrQuota) || n != 0 {
		t.Fatalf("oversized datagram returned (%d, %v), want (0, ErrQuota)", n, err)
	}
	if raw.writes.Load() != 1 || raw.bytes.Load() != 20 {
		t.Fatalf("underlying UDP conn saw %d writes / %d bytes, want 1 / 20", raw.writes.Load(), raw.bytes.Load())
	}
}
