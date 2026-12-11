package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
)

// errInventoryApplyRemoved answers the retired inventory-agent modes of
// node install (INS-44): that path ran the node agent as root. It is a fixed
// error, not an unknown-flag error, so an operator learns the replacement.
var errInventoryApplyRemoved = errors.New("shapebox node install --plan-for-apply and --apply-plan were removed (INS-44): install a node with `shapebox node service-plan --config FILE --output NEWFILE` and `shapebox node service-apply --plan FILE` (docs/runbooks/service-install.md); remove an existing inventory-agent installation by hand first (docs/node-installer-apply.md)")

// removedInstallFlag reports whether args name a retired mode, in any of the
// spellings the flag package accepts (-x, --x, -x=v, --x=v).
func removedInstallFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if strings.HasPrefix(a, "-") && (name == "plan-for-apply" || name == "apply-plan") {
			return true
		}
	}
	return false
}

func nodeInstall(args []string, out io.Writer) error {
	if removedInstallFlag(args) {
		return errInventoryApplyRemoved
	}
	flags := flag.NewFlagSet("node install", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	preflight := flags.Bool("preflight", false, "inspect without provisioning")
	plan := flags.Bool("plan", false, "write an informational installation plan")
	path := flags.String("config", "", "protected installer configuration")
	output := flags.String("output", "", "new protected plan file")
	if err := flags.Parse(args); err != nil {
		return errors.New("invalid node install flags")
	}
	if flags.NArg() != 0 || *preflight == *plan || *path == "" || (*preflight && *output != "") || (*plan && *output == "") {
		return errors.New("use node install --preflight or --plan with --config FILE; --plan requires --output NEWFILE; install with shapebox node service-plan and service-apply")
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
