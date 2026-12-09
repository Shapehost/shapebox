package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
)

func nodeInstall(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node install", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	preflight := flags.Bool("preflight", false, "inspect without provisioning")
	plan := flags.Bool("plan", false, "write an informational installation plan")
	concrete := flags.Bool("plan-for-apply", false, "write a concrete inventory-agent installation plan")
	applyPath := flags.String("apply-plan", "", "apply a protected concrete plan")
	path := flags.String("config", "", "protected installer configuration")
	output := flags.String("output", "", "new protected plan file")
	if err := flags.Parse(args); err != nil {
		return errors.New("invalid node install flags")
	}
	modes := 0
	for _, enabled := range []bool{*preflight, *plan, *concrete, *applyPath != ""} {
		if enabled {
			modes++
		}
	}
	if flags.NArg() != 0 || modes != 1 || (*applyPath != "" && (*path != "" || *output != "")) || (*applyPath == "" && *path == "") || (*preflight && *output != "") || ((*plan || *concrete) && *output == "") {
		return errors.New("use node install --preflight, --plan or --plan-for-apply with --config FILE; plans require --output NEWFILE; apply uses only --apply-plan FILE")
	}
	if *applyPath != "" {
		proposed, err := installer.ReadApplyPlan(*applyPath)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		result, err := installer.Apply(ctx, proposed, installer.SystemdRunner{})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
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
	if *concrete {
		proposed, e := installer.BuildApplyPlan(ctx, cfg, snapshot)
		if e != nil {
			return e
		}
		if e = installer.WriteApplyPlan(*output, proposed); e != nil {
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
