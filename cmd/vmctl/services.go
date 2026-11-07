package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/ccycv/agents-cloud/internal/installer"
	"github.com/ccycv/agents-cloud/internal/serviceinstall"
	"io"
	"time"
)

func nodeServices(mode string, args []string, out io.Writer) error {
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cfgPath := flags.String("config", "", "protected split-service configuration")
	planPath := flags.String("plan", "", "protected concrete plan")
	output := flags.String("output", "", "new plan file")
	if err := flags.Parse(args); err != nil {
		return errors.New("invalid service installation flags")
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected service installation argument")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var result any
	if mode == "service-plan" {
		if *cfgPath == "" || *output == "" || *planPath != "" {
			return errors.New("service-plan requires --config FILE --output NEWFILE")
		}
		cfg, err := serviceinstall.LoadConfig(*cfgPath)
		if err != nil {
			return err
		}
		observed, err := installer.Observe(ctx, cfg.Installer)
		if err != nil {
			return err
		}
		p, err := serviceinstall.BuildPlan(ctx, cfg, observed)
		if err != nil {
			return err
		}
		if err = serviceinstall.WritePlan(*output, p); err != nil {
			return err
		}
		result = p
	} else {
		if mode != "service-apply" || *planPath == "" || *cfgPath != "" || *output != "" {
			return errors.New("service-apply requires only --plan FILE")
		}
		p, err := serviceinstall.LoadPlan(*planPath)
		if err != nil {
			return err
		}
		applied, err := serviceinstall.Apply(ctx, p)
		if err != nil {
			return err
		}
		result = applied
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}
