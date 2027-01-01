//go:build darwin && !ios

// Package utunhost implements a raw IP packet device over macOS utun.
package utunhost

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	controlProtocol = 2
	interfaceOption = 2
	maxIPPacket     = 65535
)

// Device owns one kernel control socket. Close after packet workers stop.
type Device struct {
	fd       int
	name     string
	readMu   sync.Mutex
	readBuf  [maxIPPacket + 5]byte
	writeMu  sync.Mutex
	writeBuf [maxIPPacket + 4]byte
}

func parseUnit(name string) (uint32, error) {
	if name == "utun" {
		return 0, nil
	}
	number, ok := strings.CutPrefix(name, "utun")
	if !ok || number == "" {
		return 0, errors.New("device must be utun or utun followed by an index")
	}
	index, err := strconv.ParseUint(number, 10, 31)
	if err != nil || strconv.FormatUint(index, 10) != number {
		return 0, errors.New("invalid utun index")
	}
	return uint32(index + 1), nil
}

// Open asks macOS for an unused utun or a specific unit. No system
// extensions, third-party driver or external process are necessary.
func Open(name string) (*Device, error) {
	unit, err := parseUnit(name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, controlProtocol)
	if err != nil {
		return nil, fmt.Errorf("open utun control socket: %w", err)
	}
	success := false
	defer func() {
		if !success {
			unix.Close(fd)
		}
	}()
	unix.CloseOnExec(fd)
	var info unix.CtlInfo
	copy(info.Name[:], "com.apple.net.utun_control")
	if err := unix.IoctlCtlInfo(fd, &info); err != nil {
		return nil, fmt.Errorf("resolve utun control: %w", err)
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: unit}); err != nil {
		return nil, fmt.Errorf("connect utun: %w", err)
	}
	actual, err := unix.GetsockoptString(fd, controlProtocol, interfaceOption)
	if err != nil {
		return nil, fmt.Errorf("read utun name: %w", err)
	}
	if actual == "utun" {
		return nil, errors.New("kernel did not return a concrete utun name")
	}
	if _, err := parseUnit(actual); err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("set utun nonblocking: %w", err)
	}
	success = true
	return &Device{fd: fd, name: actual}, nil
}

func (d *Device) Name() string { return d.name }
func (d *Device) Close() error { return unix.Close(d.fd) }

func family(packet []byte) (uint32, bool) {
	if len(packet) == 0 || len(packet) > maxIPPacket {
		return 0, false
	}
	switch packet[0] >> 4 {
	case 4:
		return unix.AF_INET, len(packet) >= 20
	case 6:
		return unix.AF_INET6, len(packet) >= 40
	default:
		return 0, false
	}
}

func decodeFrame(frame []byte) ([]byte, bool) {
	if len(frame) < 4 {
		return nil, false
	}
	packet := frame[4:]
	af, ok := family(packet)
	return packet, ok && binary.BigEndian.Uint32(frame[:4]) == af
}

func encodeFrame(packet []byte) ([]byte, error) {
	af, ok := family(packet)
	if !ok {
		return nil, errors.New("invalid IP packet")
	}
	frame := make([]byte, len(packet)+4)
	binary.BigEndian.PutUint32(frame[:4], af)
	copy(frame[4:], packet)
	return frame, nil
}

func wait(ctx context.Context, fd int, events int16) error {
	fds := []unix.PollFd{{Fd: int32(fd), Events: events}}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		fds[0].Revents = 0
		_, err := unix.Poll(fds, 100)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return io.ErrClosedPipe
		}
		if fds[0].Revents&events != 0 {
			return nil
		}
	}
}

// utun prefixes each packet with a four-byte network-order address family.
func (d *Device) ReadPacket(ctx context.Context) ([]byte, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()
	frame := d.readBuf[:]
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := unix.Read(d.fd, frame)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EAGAIN):
			if err := wait(ctx, d.fd, unix.POLLIN); err != nil {
				return nil, err
			}
			continue
		case err != nil:
			return nil, err
		case n == 0:
			return nil, io.EOF
		}
		if packet, ok := decodeFrame(frame[:n]); ok {
			out := make([]byte, len(packet))
			copy(out, packet)
			return out, nil
		}
	}
}

func (d *Device) WritePacket(ctx context.Context, packet []byte) error {
	af, ok := family(packet)
	if !ok {
		return errors.New("invalid IP packet")
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	frame := d.writeBuf[:len(packet)+4]
	binary.BigEndian.PutUint32(frame[:4], af)
	copy(frame[4:], packet)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := unix.Write(d.fd, frame)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EAGAIN):
			if err := wait(ctx, d.fd, unix.POLLOUT); err != nil {
				return err
			}
			continue
		case errors.Is(err, unix.ENOBUFS):
			// A full kernel queue is packet loss, not a fatal session error.
			return nil
		case err != nil:
			return err
		case n != len(frame):
			return io.ErrShortWrite
		default:
			return nil
		}
	}
}
