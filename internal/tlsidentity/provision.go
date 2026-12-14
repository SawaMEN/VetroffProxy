package tlsidentity

import (
	"errors"
	"os"
	"path/filepath"
)

// ProvisionLocalIdentity creates a new private directory with a local TLS
// certificate and key. Existing directories (including symlinks) are rejected.
// The parent must be an operator-controlled directory.
func ProvisionLocalIdentity(dir, name string) (string, error) {
	if dir == "" {
		return "", errors.New("TLS identity directory is required")
	}
	identity, err := GenerateLocalIdentity(name)
	if err != nil {
		return "", err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(cert)
			_ = os.Remove(key)
			_ = os.Remove(dir)
		}
	}()
	for _, file := range []struct {
		path string
		data []byte
	}{
		{cert, identity.CertificatePEM},
		{key, identity.PrivateKeyPEM},
	} {
		f, err := os.OpenFile(file.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return "", err
		}
		_, writeErr := f.Write(file.data)
		if writeErr == nil {
			writeErr = f.Sync()
		}
		closeErr := f.Close()
		if writeErr != nil {
			return "", writeErr
		}
		if closeErr != nil {
			return "", closeErr
		}
	}
	ok = true
	return identity.PinSHA256, nil
}
