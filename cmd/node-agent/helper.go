package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/localhelper"
)

func helperCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("helper or doctor mode required")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	if args[0] == "helper" || args[0] == "helper-recovery" {
		// BRW-11: take NOTIFY_SOCKET out of the environment before any
		// child (systemctl during PrepareDelegatedCgroups, ip, nft, the
		// jailer) can inherit it. Serve still sends READY=1 to it.
		if err := localhelper.DetachServiceNotification(); err != nil {
			return err
		}
		path := flags.String("config", "", "protected local helper configuration")
		if err := flags.Parse(args[1:]); err != nil {
			return errors.New("invalid helper flags")
		}
		if *path == "" || flags.NArg() != 0 {
			return errors.New("helper requires --config FILE")
		}
		cfg, err := localhelper.LoadConfig(*path)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if args[0] == "helper-recovery" {
			return localhelper.ServeHistoricalRecovery(ctx, cfg)
		}
		if cfg.HistoricalRecovery != nil {
			return errors.New("historical recovery configuration requires helper-recovery command")
		}
		if cfg.SmokeProfileFile != "" {
			profile, e := hostruntime.LoadProfileForInspection(cfg.SmokeProfileFile)
			if e != nil {
				return e
			}
			var limits []hostruntime.FleetLimits
			if cfg.RuntimeCapacity != nil {
				limits = append(limits, *cfg.RuntimeCapacity)
			}
			if e = hostruntime.PrepareDelegatedCgroups(ctx, profile, limits...); e != nil {
				return fmt.Errorf("prepare delegated cgroups: %w", e)
			}
		}
		return localhelper.Serve(ctx, cfg)
	}
	if args[0] == "smoke" || args[0] == "smoke-inspect" || args[0] == "smoke-fence" {
		socket := flags.String("helper-socket", "", "protected local helper socket")
		id := flags.String("operation-id", "", "canonical smoke operation identity")
		if err := flags.Parse(args[1:]); err != nil {
			return errors.New("invalid smoke flags")
		}
		if *socket == "" || *id == "" || flags.NArg() != 0 {
			return errors.New("smoke requires --helper-socket PATH --operation-id ID")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if args[0] == "smoke-fence" {
			result, err := localhelper.Fence(ctx, *socket, *id)
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(out)
			encoder.SetIndent("", "  ")
			return encoder.Encode(result)
		}
		if args[0] == "smoke-inspect" {
			result, err := localhelper.Lookup(ctx, *socket, *id)
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(out)
			encoder.SetIndent("", "  ")
			return encoder.Encode(result)
		}
		result, err := localhelper.Smoke(ctx, *socket, *id)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(result); err != nil {
			return err
		}
		if !result.Receipt.Success || !result.Receipt.Evidence.CleanupVerified {
			return errors.New("Linux smoke failed; inspect receipt and owned journal")
		}
		return nil
	}
	if args[0] != "doctor" {
		return errors.New("unsupported helper mode")
	}
	socket := flags.String("helper-socket", "", "protected local helper socket")
	if err := flags.Parse(args[1:]); err != nil {
		return errors.New("invalid doctor flags")
	}
	if *socket == "" || flags.NArg() != 0 {
		return errors.New("doctor requires --helper-socket PATH")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result, err := localhelper.Probe(ctx, *socket)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(result); err != nil {
		return err
	}
	if result.Snapshot.Status != "PreflightPassed" {
		return errors.New("helper observed unmet prerequisites; no readiness qualification")
	}
	return nil
}
