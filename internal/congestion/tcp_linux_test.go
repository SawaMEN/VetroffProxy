package congestion

import (
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func current(t *testing.T, c syscall.Conn) string {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got string
	if e := raw.Control(func(fd uintptr) { got, err = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION) }); e != nil {
		t.Fatal(e)
	}
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestCongestionTCPSockets(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	original := current(t, listener)
	choice := "reno"
	if original == choice {
		for _, id := range []string{"cubic", "bbr"} {
			if ValidateTCP(id) == nil {
				choice = id
				break
			}
		}
	}
	if err := ValidateTCP(choice); err != nil {
		t.Skip("no approved TCP profile on this host")
	}
	if err := ApplyTCP(listener, choice); err != nil {
		t.Fatal(err)
	}
	for _, outer := range []DialFunc{nil, (&net.Dialer{Timeout: time.Second}).DialContext} {
		client, err := TCPDial(outer, choice)(t.Context(), "tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		for _, c := range []syscall.Conn{client.(syscall.Conn), server, listener} {
			if got := current(t, c); got != choice {
				t.Fatalf("socket uses %q, want %q", got, choice)
			}
		}
	}
	other, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if got := current(t, other); got != original {
		t.Fatalf("unrelated listener changed from %s to %s", original, got)
	}
}
