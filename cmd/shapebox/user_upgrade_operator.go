//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

var (
	errUpgradeOperatorUsage  = errors.New("usage: shapebox user upgrade-coordinate --origin HTTPS --state-dir PATH [--ca-file PATH] --review-dir PATH --review-sha256 HEX")
	errUpgradeOperatorFailed = errors.New("upgrade coordination unconfirmed, review the attempt before retrying")
	errUpgradeOperatorOutput = errors.New("upgrade coordination completed but output failed")
)

func userUpgradeOperatorCommand(args []string, out io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runUserUpgradeOperator(ctx, args, out, (*userclient.Client).RunReviewedUpgrade)
}

func runUserUpgradeOperator(parent context.Context, args []string, out io.Writer, coordinate func(*userclient.Client, context.Context, string, string) error) error {
	flags := flag.NewFlagSet("user upgrade-coordinate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var cfg userclient.Config
	var dir, pin string
	for name, dest := range map[string]*string{
		"origin": &cfg.Origin, "state-dir": &cfg.StateDirectory, "ca-file": &cfg.CAFile,
		"review-dir": &dir, "review-sha256": &pin,
	} {
		flags.Func(name, "", func(value string) error {
			if *dest != "" || value == "" || strings.HasPrefix(value, "-") {
				return errUpgradeOperatorUsage
			}
			*dest = value
			return nil
		})
	}
	validDir := func(path string) bool {
		return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || !strings.HasPrefix(cfg.Origin, "https://") ||
		!validDir(cfg.StateDirectory) || !validDir(dir) || !caSHA256Pattern.MatchString(pin) || pin == strings.Repeat("0", 64) {
		return errUpgradeOperatorUsage
	}

	ctx, cancel := context.WithTimeout(parent, 180*time.Second)
	defer cancel()
	// Open normally creates missing profile directories. Coordination
	// uses a profile the administrator has already provisioned.
	info, err := os.Lstat(cfg.StateDirectory)
	if err != nil || !info.IsDir() || ctx.Err() != nil {
		return errUpgradeOperatorFailed
	}
	client, err := userclient.Open(cfg)
	if err != nil {
		return errUpgradeOperatorFailed
	}
	defer client.Close()
	if ctx.Err() != nil || coordinate(client, ctx, dir, pin) != nil || ctx.Err() != nil {
		return errUpgradeOperatorFailed
	}
	const result = "{\"upgrade_coordination\":\"completed\"}\n"
	if n, err := io.WriteString(out, result); err != nil || n != len(result) {
		return errUpgradeOperatorOutput
	}
	return nil
}
