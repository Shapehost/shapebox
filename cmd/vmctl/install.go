package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/ccycv/agents-cloud/internal/installer"
)

func nodeInstall(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node install", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	preflight := flags.Bool("preflight", false, "inspect without provisioning")
	plan := flags.Bool("plan", false, "write a proposed installation plan")
	path := flags.String("config", "", "protected installer configuration")
	output := flags.String("output", "", "new protected plan file")
	if err := flags.Parse(args); err != nil {
		return errors.New("invalid node install flags")
	}
	if flags.NArg() != 0 || *path == "" || *preflight == *plan || (*preflight && *output != "") || (*plan && *output == "") {
		return errors.New("use node install --preflight --config FILE or --plan --config FILE --output NEWFILE")
	}
	cfg, err := installer.LoadConfig(*path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	snapshot, err := installer.Observe(ctx, cfg)
	if err != nil {
		return err
	}
	var result any = snapshot
	if *plan {
		proposed, e := installer.BuildPlan(cfg, snapshot)
		if e != nil {
			return e
		}
		if e = installer.WritePlan(*output, proposed); e != nil {
			return e
		}
		result = proposed
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(result); err != nil {
		return err
	}
	if snapshot.Status != "PreflightPassed" {
		return errors.New("preflight has unmet prerequisites; inspect findings")
	}
	return nil
}
