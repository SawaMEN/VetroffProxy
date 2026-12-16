package tlsidentity

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"time"
)

// CertificateStore retains the last valid certificate/key pair. A reload only
// affects new handshakes; callers must not mutate certificates returned by Get.
// Session resumption can retain the previous authenticated TLS session.
type CertificateStore struct {
	certFile, keyFile string
	validate          func(*tls.Certificate) error
	current           atomic.Pointer[tls.Certificate]
}

func NewCertificateStore(certFile, keyFile string) (*CertificateStore, error) {
	return NewCertificateStoreWithValidator(certFile, keyFile, nil)
}

// NewCertificateStoreWithValidator also checks backend-specific key and
// certificate requirements before publishing either the initial pair or a reload.
// The validator may inspect the candidate but must not modify or retain it.
func NewCertificateStoreWithValidator(certFile, keyFile string, validate func(*tls.Certificate) error) (*CertificateStore, error) {
	store := &CertificateStore{certFile: certFile, keyFile: keyFile, validate: validate}
	if err := store.Reload(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *CertificateStore) Reload() error {
	pair, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return errors.New("cannot load matching TLS certificate and key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return errors.New("invalid TLS leaf certificate")
	}
	if !validAt(leaf, time.Now()) {
		return errors.New("TLS certificate is outside its validity period")
	}
	pair.Leaf = leaf
	if s.validate != nil {
		if err := s.validate(&pair); err != nil {
			return err
		}
	}
	s.current.Store(&pair)
	return nil
}

func validAt(leaf *x509.Certificate, now time.Time) bool {
	return leaf != nil && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

func (s *CertificateStore) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.getAt(time.Now())
}

func (s *CertificateStore) getAt(now time.Time) (*tls.Certificate, error) {
	pair := s.current.Load()
	if pair == nil {
		return nil, errors.New("TLS certificate unavailable")
	}
	if !validAt(pair.Leaf, now) {
		return nil, errors.New("TLS certificate is outside its validity period")
	}
	return pair, nil
}

// Expiry reports the active certificate's expiration time, even if expired.
// It does not expose key material or change the store.
func (s *CertificateStore) Expiry() (time.Time, bool) {
	pair := s.current.Load()
	if pair == nil || pair.Leaf == nil {
		return time.Time{}, false
	}
	return pair.Leaf.NotAfter.UTC(), true
}
