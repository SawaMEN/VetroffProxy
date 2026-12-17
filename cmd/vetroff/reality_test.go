package main

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRealityFlags(t *testing.T) {
	for _, args := range [][]string{{"--reality-config="}, {"--reality-config", "a", "--reality-config", "b"}} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		realityFlag(fs)
		if fs.Parse(args) == nil {
			t.Fatal("invalid flag accepted")
		}
	}
}

func TestRealityKeygen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file permissions")
	}
	dir := filepath.Join(t.TempDir(), "private")
	var output bytes.Buffer
	args := []string{"--out", dir, "--server-name", "test.example"}
	if err := realityKeygen(args, &output); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "private_key") || output.Len() > 200 {
		t.Fatal("sensitive output")
	}
	for _, name := range []string{"server.json", "client.json"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe identity")
		}
	}
	if err := realityKeygen(args, &output); err == nil {
		t.Fatal("overwrote identity")
	}
}
