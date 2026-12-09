package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

func userCheckpointOrdinaryDisposalRepairCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("user checkpoint-ordinary-resume-disposal-repair", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private authenticated profile")
	ca := f.String("ca-file", "", "custom TLS CA")
	dev := f.Bool("dev-loopback", false, "explicit loopback development HTTP")
	name := f.String("request", "", "stable request name for exact replay")
	project := f.String("project", "", "project ID")
	machine := f.String("machine", "", "machine ID")
	path := f.String("input-file", "", "absolute non-secret JSON constraints file")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *name == "" || *project == "" || *machine == "" || *path == "" {
		return errors.New("checkpoint-ordinary-resume-disposal-repair requires --request, --project, --machine and --input-file")
	}
	raw, e := readResumeRetirementInput(*path)
	if e != nil {
		return e
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, e := c.RepairOrdinaryResumeDisposal(ctx, *name, *project, *machine, raw)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
