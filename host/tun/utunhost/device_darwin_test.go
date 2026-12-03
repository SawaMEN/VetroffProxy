//go:build darwin && !ios

package utunhost

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParseUnit(t *testing.T) {
	for name, want := range map[string]uint32{"utun": 0, "utun0": 1, "utun12": 13} {
		got, err := parseUnit(name)
		if err != nil || got != want {
			t.Errorf("%s: %d, %v", name, got, err)
		}
	}
	for _, name := range []string{"", "en0", "utun-1", "utun01", "utun+1", "utun2147483648"} {
		if _, err := parseUnit(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
}

func TestFrameRoundTrip(t *testing.T) {
	for _, af := range []uint32{unix.AF_INET, unix.AF_INET6} {
		packet := make([]byte, 40)
		packet[0] = 0x45
		if af == unix.AF_INET6 {
			packet[0] = 0x60
		}
		frame, err := encodeFrame(packet)
		if err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint32(frame[:4]) != af {
			t.Fatal("wrong address family")
		}
		got, ok := decodeFrame(frame)
		if !ok || !bytes.Equal(got, packet) {
			t.Fatal("packet changed")
		}
		frame[3] = 0
		if _, ok := decodeFrame(frame); ok {
			t.Fatal("accepted wrong family")
		}
	}
	for _, packet := range [][]byte{nil, {0x45}, {0x70}, make([]byte, maxIPPacket+1)} {
		if _, err := encodeFrame(packet); err == nil {
			t.Fatal("accepted malformed packet")
		}
	}
	if _, ok := decodeFrame([]byte{0, 0, 0}); ok {
		t.Fatal("accepted short header")
	}
}

func TestWaitCancellation(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := wait(ctx, fds[0], unix.POLLIN); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected wait result: %v", err)
	}
}

func TestUTUNOpen(t *testing.T) {
	if os.Getenv("VETROFF_UTUN_TEST") != "1" {
		t.Skip("requires explicit privileged utun smoke test")
	}
	device, err := Open("utun")
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	if _, err := net.InterfaceByName(device.Name()); err != nil {
		t.Fatal(err)
	}
}
