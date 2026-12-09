package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"io"
	"time"
)

func certificateRecoveryCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("certificate-recovery", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "protected node configuration")
	ticket := f.String("ticket-file", "", "protected recovery ticket JSON")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *path == "" || (args[0] == "certificate-recovery-prepare" && *ticket != "") || (args[0] == "certificate-recovery-redeem" && *ticket == "") {
		return errors.New("recovery requires --config and redemption additionally --ticket-file")
	}
	cfg, e := nodeclient.LoadConfig(*path)
	if e != nil {
		return errors.New("invalid node configuration")
	}
	client, e := nodeclient.OpenCertificateRecovery(cfg)
	if e != nil {
		return e
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var result nodeclient.CertificateRecoveryPreparation
	if args[0] == "certificate-recovery-prepare" {
		result, e = client.PrepareCertificateRecovery(ctx)
	} else {
		raw, err := protected.ReadSecret(*ticket)
		if err != nil {
			return errors.New("protected recovery ticket required")
		}
		var t struct {
			Version int    `json:"version"`
			Token   string `json:"token"`
		}
		if len(raw) > 8192 || json.Unmarshal(raw, &t) != nil || t.Version != 1 {
			return errors.New("invalid recovery ticket file")
		}
		result, e = client.RedeemCertificateRecovery(ctx, t.Token)
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
