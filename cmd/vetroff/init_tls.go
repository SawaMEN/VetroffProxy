package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/SawaMEN/VetroffProxy/internal/tlsidentity"
)

func initTLSCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("init-tls", flag.ContinueOnError)
	fs.SetOutput(out)
	name := fs.String("name", "", "operator-controlled server DNS name or IP address")
	dir := fs.String("out", "", "new private TLS identity directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *dir == "" || fs.NArg() != 0 {
		return errors.New("init-tls requires --name and --out")
	}
	pin, err := tlsidentity.ProvisionLocalIdentity(*dir, *name)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Pin string `json:"pin_sha256"`
	}{Pin: pin})
}
