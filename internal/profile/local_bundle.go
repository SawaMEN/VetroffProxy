package profile

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/SawaMEN/VetroffProxy/internal/cluster"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
)

// LocalBundle validates a certificate and profile explicitly supplied by a
// trusted operator. It does not import system-wide trust or trust network data.
// The directory must remain under the control of the current user.
func LocalBundle(dir string) (linkPath, certPath string, err error) {
	fail := errors.New("invalid or untrusted local TLS bundle")
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return "", "", fail
	}
	link := filepath.Join(dir, "connection.txt")
	cert := filepath.Join(dir, "cert.pem")
	p, err := ReadSecretFile(link)
	if err != nil || len(p.Servers) != 1 || p.PinSHA256 == "" {
		return "", "", fail
	}
	u, err := cluster.Origin(p.Servers[0])
	if err != nil || (p.SNI != "" && !strings.EqualFold(p.SNI, u.Hostname())) {
		return "", "", fail
	}
	info, err = os.Lstat(cert)
	if err != nil || !info.Mode().IsRegular() {
		return "", "", fail
	}
	f, err := os.Open(cert)
	if err != nil {
		return "", "", fail
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return "", "", fail
	}
	const limit = 16 << 10
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return "", "", fail
	}
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return "", "", fail
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) || leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return "", "", fail
	}
	if tlsidentity.Pin(leaf) != p.PinSHA256 {
		return "", "", fail
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: u.Hostname()}); err != nil {
		return "", "", fail
	}
	return link, cert, nil
}
