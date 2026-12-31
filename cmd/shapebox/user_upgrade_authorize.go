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
	errUpgradeAuthorizeUsage  = errors.New("usage: shapebox user node-upgrade-authorize --origin HTTPS --state-dir PATH [--ca-file PATH] --node ID --class ii --target-artifacts FILE --review-sha256 HEX --request KEY")
	errUpgradeAuthorizeFailed = errors.New("upgrade authorization unconfirmed, reconcile the original request and key before any further action")
	errUpgradeAuthorizeOutput = errors.New("signed upgrade authorization received but output failed, reconcile the original request and key")
)

func userUpgradeAuthorizeCommand(args []string, out io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runUserUpgradeAuthorize(ctx, args, out, (*userclient.Client).AuthorizeUpgrade)
}

func runUserUpgradeAuthorize(parent context.Context, args []string, out io.Writer, send func(*userclient.Client, context.Context, string, string, string, string) ([]byte, error)) error {
	flags := flag.NewFlagSet("user node-upgrade-authorize", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var cfg userclient.Config
	var node, class, key, file, pin string
	for name, dest := range map[string]*string{
		"origin": &cfg.Origin, "state-dir": &cfg.StateDirectory, "ca-file": &cfg.CAFile, "node": &node,
		"class": &class, "request": &key, "target-artifacts": &file, "review-sha256": &pin,
	} {
		flags.Func(name, "", func(value string) error {
			if *dest != "" || value == "" || strings.HasPrefix(value, "-") {
				return errUpgradeAuthorizeUsage
			}
			*dest = value
			return nil
		})
	}
	clean := func(path string) bool {
		return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || !strings.HasPrefix(cfg.Origin, "https://") ||
		!clean(cfg.StateDirectory) || !clean(file) || !nodeIDPattern.MatchString(node) || class != "ii" ||
		!caSHA256Pattern.MatchString(pin) || pin == strings.Repeat("0", 64) || len(key) == 0 || len(key) > 256 {
		return errUpgradeAuthorizeUsage
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	if info, err := os.Lstat(cfg.StateDirectory); err != nil || !info.IsDir() || ctx.Err() != nil {
		return errUpgradeAuthorizeFailed
	}
	client, err := userclient.Open(cfg)
	if err != nil {
		return errUpgradeAuthorizeFailed
	}
	defer client.Close()
	raw, err := send(client, ctx, node, key, file, pin)
	if err != nil || len(raw) == 0 || ctx.Err() != nil {
		return errUpgradeAuthorizeFailed
	}
	// The installer binds these exact bytes, including the absence of a newline.
	if n, err := out.Write(raw); err != nil || n != len(raw) {
		return errUpgradeAuthorizeOutput
	}
	return nil
}
