package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/shapehost/shapebox/internal/userclient"
	"io"
	"os"
	"path/filepath"
	"time"
)

func userCertificateRecoveryCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("certificate-recovery-ticket", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "HTTPS control plane origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private user profile")
	ca := f.String("ca-file", "", "pinned CA")
	node := f.String("node", "", "existing node ID")
	prior := f.String("prior-fingerprint", "", "expired leaf DER SHA256")
	csr := f.String("csr-sha256", "", "prepared CSR DER SHA256")
	key := f.String("request", "", "stable ticket issuance key")
	ttl := f.Int("ttl-seconds", 300, "ticket lifetime60..600")
	output := f.String("output", "", "new ticket file in private directory")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *output == "" {
		return errors.New("certificate recovery ticket requires explicit --output")
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca})
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, e := c.IssueCertificateRecovery(ctx, *key, *node, *prior, *csr, *ttl, *output)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
