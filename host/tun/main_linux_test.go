//go:build linux && !android

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeviceValidation(t *testing.T) {
	if err := validateDevice("vetroff0", 1500); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lo", "", "../bad", "0123456789abcdef"} {
		if validateDevice(name, 1500) == nil {
			t.Fatalf("accepted %q", name)
		}
	}
	if validateDevice("vetroff0", 1279) == nil {
		t.Fatal("accepted invalid MTU")
	}
}

func TestReadLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "link")
	if err := os.WriteFile(path, []byte("example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readLink(path); err != nil || got != "example" {
		t.Fatalf("read link: %q, %v", got, err)
	}
	symlink := path + ".symlink"
	if err := os.Symlink(path, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := readLink(symlink); err == nil {
		t.Fatal("accepted symlink")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readLink(path); err == nil {
		t.Fatal("accepted public file")
	}
}
