package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

type hostStackOptions struct {
	plan, status, stack string
	disarm              bool
}

func parseHostStackOptions(args []string) (hostStackOptions, error) {
	var opts hostStackOptions
	usage := errors.New("host-stack-sanction requires --plan FILE [--disarm] [--expect-status armed|unchanged|disarmed --expect-stack-sha256 HEX]")
	flags := flag.NewFlagSet("host-stack-sanction", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	once := func(target *string) func(string) error {
		return func(value string) error {
			if *target != "" || value == "" {
				return usage
			}
			*target = value
			return nil
		}
	}
	flags.Func("plan", "protected concrete plan the installation was applied from", once(&opts.plan))
	flags.Func("expect-status", "required action under the installer lock", once(&opts.status))
	flags.Func("expect-stack-sha256", "required observed stack digest, or prior baseline digest for disarm", once(&opts.stack))
	var seenDisarm bool
	flags.BoolFunc("disarm", "remove the baseline instead", func(value string) error {
		if seenDisarm {
			return usage
		}
		seenDisarm = true
		var err error
		opts.disarm, err = strconv.ParseBool(value)
		return err
	})
	if flags.Parse(args) != nil || flags.NArg() != 0 || opts.plan == "" {
		return hostStackOptions{}, usage
	}
	if opts.status != "" || opts.stack != "" {
		valid := opts.status == "armed" || opts.status == "unchanged"
		if opts.disarm {
			valid = opts.status == "disarmed"
		}
		if !valid || !sha256Text.MatchString(opts.stack) {
			return hostStackOptions{}, usage
		}
	}
	return opts, nil
}

// nodeHostStackSanction records the installed node's current host stack as
// the sanctioned CKP-22 baseline (docs/runbooks/host-stack-upgrades.md). It is
// a local root operation on the node host and takes the same protected plan
// as service-apply. --disarm removes the baseline instead.
func nodeHostStackSanction(args []string, out io.Writer) error {
	opts, err := parseHostStackOptions(args)
	if err != nil {
		return err
	}
	p, err := serviceinstall.LoadPlan(opts.plan)
	if err != nil {
		return err
	}
	var r serviceinstall.HostStackSanction
	if opts.disarm {
		if opts.status != "" {
			r, err = serviceinstall.DisarmHostStackExpected(p, opts.stack)
		} else {
			r, err = serviceinstall.DisarmHostStack(p)
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if opts.status != "" {
			r, err = serviceinstall.SanctionHostStackExpected(ctx, p, opts.status, opts.stack)
		} else {
			r, err = serviceinstall.SanctionHostStack(ctx, p)
		}
	}
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(r)
}
