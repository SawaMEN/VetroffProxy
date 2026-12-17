package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/SawaMEN/VetroffProxy/internal/reality"
)

func realityKeygen(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("vetroff reality-keygen", flag.ContinueOnError)
	fs.SetOutput(out)
	dir := fs.String("out", "", "new private directory for server.json and client.json")
	name := fs.String("server-name", "", "lowercase DNS name of the server")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dir == "" || *name == "" {
		return errors.New("use reality-keygen --server-name <dns-name> --out <new-directory>")
	}
	if err := reality.Generate(*dir, *name); err != nil {
		return err
	}
	_, err := fmt.Fprintln(out, "Created private server.json and client.json. Only distribute client.json through an authenticated channel.")
	return err
}

func realityFlag(fs *flag.FlagSet) *string {
	path := new(string)
	fs.Func("reality-config", "experimental NSS REALITY v1 identity file", func(s string) error {
		if *path != "" || s == "" {
			return errors.New("supply exactly one REALITY identity file")
		}
		*path = s
		return nil
	})
	return path
}
