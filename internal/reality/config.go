package reality

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	id "github.com/SawaMEN/VetroffProxy/internal/realityidentity"
	"github.com/SawaMEN/VetroffProxy/internal/safejson"
	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
)

var ErrConfig = errors.New("invalid or unsupported REALITY v1 configuration")
var ErrUnavailable = errors.New("REALITY requires the experimental Vetroff NSS 3.135 build")

func validName(s string) bool {
	p, err := tlsidentity.Normalize(s, "")
	return s != "" && err == nil && p.SNI == s
}

type serverFile struct {
	Version int      `json:"version"`
	Name    string   `json:"server_name"`
	Private string   `json:"private_key"`
	IDs     []string `json:"short_ids"`
}

// ClientConfig is the portable, client-only REALITY identity.
type ClientConfig struct {
	ServerName string `json:"server_name"`
	PublicKey  string `json:"public_key"`
	ShortID    string `json:"short_id"`
}

func (cfg ClientConfig) Client() (*Client, error) {
	return NewClient(cfg.ServerName, id.ClientIdentity{PublicKey: cfg.PublicKey, ShortID: cfg.ShortID})
}

type clientFile struct {
	Version int    `json:"version"`
	Name    string `json:"server_name"`
	Public  string `json:"public_key"`
	ID      string `json:"short_id"`
}

func LoadServer(path string) (*Server, error) {
	return LoadServerWithCache(path, nil)
}

func LoadServerWithCache(path string, cache *ReplayCache) (*Server, error) {
	var f serverFile
	if err := readFile(path, &f); err != nil {
		return nil, err
	}
	if f.Version != 1 {
		return nil, ErrConfig
	}
	server, err := NewServer(f.Name, id.ServerIdentity{PrivateKey: f.Private, ShortIDs: f.IDs})
	if err == nil && cache != nil {
		server.ReplayCache = cache
	}
	return server, err
}

func LoadClient(path string) (*Client, error) {
	cfg, err := ReadClientConfig(path)
	if err != nil {
		return nil, err
	}
	return cfg.Client()
}

func ReadClientConfig(path string) (*ClientConfig, error) {
	var f clientFile
	if err := readFile(path, &f); err != nil {
		return nil, err
	}
	if f.Version != 1 {
		return nil, ErrConfig
	}
	cfg := &ClientConfig{ServerName: f.Name, PublicKey: f.Public, ShortID: f.ID}
	if _, err := cfg.Client(); err != nil {
		return nil, ErrConfig
	}
	return cfg, nil
}

func readFile(path string, dst any) error {
	before, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return ErrConfig
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("REALITY requires an owner-only regular config file (0600)")
	}
	if safejson.Decode(f, 16<<10, dst) != nil {
		return ErrConfig
	}
	return nil
}

// Generate creates a new, owner-only directory. Never overwrite an existing
// identity, including on concurrent invocations.
func Generate(dir, name string) error {
	if !validName(name) {
		return ErrConfig
	}
	s, err := id.GenerateIdentity(false)
	if err != nil {
		return err
	}
	c, err := s.Client(s.ShortIDs[0])
	if err != nil {
		return err
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	write := func(file string, v any) error {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		defer clear(raw)
		f, err := os.OpenFile(filepath.Join(dir, file), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(append(raw, '\n'))
		return errors.Join(err, f.Close())
	}
	if err = write("server.json", serverFile{1, name, s.PrivateKey, s.ShortIDs}); err == nil {
		err = write("client.json", clientFile{1, name, c.PublicKey, c.ShortID})
	}
	if err != nil {
		_ = os.Remove(filepath.Join(dir, "client.json"))
		_ = os.Remove(filepath.Join(dir, "server.json"))
		_ = os.Remove(dir)
	}
	return err
}
