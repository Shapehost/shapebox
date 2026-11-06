package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ccycv/agents-cloud/internal/localhelper"
)

func helperCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("helper or doctor mode required")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	if args[0] == "helper" {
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
		return localhelper.Serve(ctx, cfg)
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
