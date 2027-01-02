package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

var errUpgradeRecoverUsage = errors.New("usage: shapebox node upgrade-apply --recover --plan FILE --recovery-dir DIR --releases DIR --schema NAME --checkpoint-sha256 HEX --operator-intent-sha256 HEX --decision-sha256 HEX --publisher-sha256 HEX --source-manifest-sha256 HEX --control-plane-sha256 HEX --observer-fd 3")

func nodeUpgradeRecover(args []string, out io.Writer) error {
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runUpgradeRecover(parent, args, out, func(ctx context.Context, req serviceinstall.RebootRecovery) ([]byte, error) {
		// Only a fully validated, live request reaches this closure. The
		// service consumes this inherited descriptor on every return path.
		return serviceinstall.RecoverReboot(ctx, req, os.NewFile(3, "upgrade recovery observer"))
	})
}

func runUpgradeRecover(parent context.Context, args []string, out io.Writer, recover func(context.Context, serviceinstall.RebootRecovery) ([]byte, error)) error {
	var req serviceinstall.RebootRecovery
	var observer, plan, dir, releases string
	var recovering bool
	fields := map[string]*string{
		"--plan": &plan, "--recovery-dir": &dir, "--releases": &releases, "--schema": &req.Schema,
		"--checkpoint-sha256": &req.CheckpointSHA256, "--operator-intent-sha256": &req.OperatorIntentSHA256,
		"--decision-sha256": &req.DecisionSHA256, "--publisher-sha256": &req.PublisherSHA256,
		"--source-manifest-sha256": &req.SourceManifestSHA256, "--control-plane-sha256": &req.ControlPlaneSHA256,
		"--observer-fd": &observer,
	}
	// This command has one mode and no defaults. Requiring the explicit
	// long-option spelling also refuses boolean and descriptor aliases.
	for i := 0; i < len(args); i++ {
		name := args[i]
		if name == "--recover" {
			if recovering {
				return errUpgradeRecoverUsage
			}
			recovering = true
			continue
		}
		dst, ok := fields[name]
		if !ok || *dst != "" || i+1 == len(args) {
			return errUpgradeRecoverUsage
		}
		i++
		value := args[i]
		if value == "" || value[0] == '-' || strings.ContainsAny(value, "\x00\r\n") {
			return errUpgradeRecoverUsage
		}
		*dst = value
	}
	req.PlanPath, req.RecoveryDir, req.ReleasesDir = plan, dir, releases
	if !recovering || observer != "3" || !req.Valid() || parent == nil || out == nil || recover == nil {
		return errUpgradeRecoverUsage
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := recover(ctx, req)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New("empty upgrade recovery receipt")
	}
	result := make([]byte, len(raw)+1)
	copy(result, raw)
	result[len(raw)] = '\n'
	if n, err := out.Write(result); err != nil || n != len(result) {
		return errors.New("could not write upgrade recovery receipt")
	}
	// The supervisor must require a successful exit as well as a complete
	// receipt. A cancellation during output must not become success.
	return ctx.Err()
}
