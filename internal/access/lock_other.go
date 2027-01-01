//go:build !unix

package access

func ValidateStateLocation(string) error { return ErrState }
func lockState(string) (func(), error)   { return nil, ErrState }
