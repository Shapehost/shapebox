package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// nodeHostStackSanction records the installed node's current host stack as
// the sanctioned CKP-22 baseline (docs/runbooks/host-stack-upgrades.md). It is
// a local root operation on the node host and takes the same protected plan
// as service-apply. --disarm removes the baseline instead.
func nodeHostStackSanction(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("host-stack-sanction", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	planPath := flags.String("plan", "", "protected concrete plan the installation was applied from")
	disarm := flags.Bool("disarm", false, "remove the baseline instead (the guard stops refusing; re-arming needs the drain check)")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *planPath == "" {
		return errors.New("host-stack-sanction requires --plan FILE [--disarm]")
	}
	p, err := serviceinstall.LoadPlan(*planPath)
	if err != nil {
		return err
	}
	var r serviceinstall.HostStackSanction
	if *disarm {
		r, err = serviceinstall.DisarmHostStack(p)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		r, err = serviceinstall.SanctionHostStack(ctx, p)
	}
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(r)
}
