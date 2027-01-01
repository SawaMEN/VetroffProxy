//go:build !linux

package congestion

func probe(string) error        { return ErrUnavailable }
func set(uintptr, string) error { return ErrUnavailable }
