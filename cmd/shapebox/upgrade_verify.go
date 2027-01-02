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
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

var errUpgradeVerifyUsage = errors.New("usage: shapebox node upgrade-verify --plan FILE --recovery-dir DIR --checkpoint-sha256 HEX --operator-intent-sha256 HEX --receipt-sha256 HEX --qualification-sha256 HEX")

func nodeUpgradeVerify(args []string, out io.Writer) error {
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runUpgradeVerify(parent, args, out, serviceinstall.VerifyRebootRollback)
}

func runUpgradeVerify(parent context.Context, args []string, out io.Writer, check func(context.Context, string, string, serviceinstall.RebootVerification) (serviceinstall.VerifiedReboot, error)) error {
	flags := flag.NewFlagSet("node upgrade-verify", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var plan, dir string
	var pins serviceinstall.RebootVerification
	for name, dst := range map[string]*string{
		"plan": &plan, "recovery-dir": &dir, "checkpoint-sha256": &pins.CheckpointSHA256,
		"operator-intent-sha256": &pins.OperatorIntentSHA256, "receipt-sha256": &pins.ReceiptSHA256, "qualification-sha256": &pins.QualificationSHA256,
	} {
		flags.Func(name, "", func(s string) error {
			if s == "" || *dst != "" || s[0] == '-' {
				return errUpgradeVerifyUsage
			}
			*dst = s
			return nil
		})
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || plan == "" || dir == "" || !pins.Valid() || parent == nil || check == nil || out == nil {
		return errUpgradeVerifyUsage
	}
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	result, err := check(ctx, plan, dir, pins)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if n, err := out.Write(append(raw, '\n')); err != nil || n != len(raw)+1 {
		return errors.New("could not write upgrade verification result")
	}
	return nil
}
