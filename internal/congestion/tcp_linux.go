package congestion

import "golang.org/x/sys/unix"

func probe(id string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return ErrUnavailable
	}
	defer unix.Close(fd)
	return set(uintptr(fd), id)
}

func set(fd uintptr, id string) error {
	if unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, id) != nil {
		return ErrUnavailable
	}
	current, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	if err != nil || current != id {
		return ErrUnavailable
	}
	return nil
}
