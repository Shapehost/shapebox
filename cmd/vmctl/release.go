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
	"time"

	"github.com/ccycv/agents-cloud/internal/release"
)

func releaseCommand(args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "verify" && args[0] != "extract") {
		return errors.New("usage: vmctl release verify|extract --manifest FILE --signature FILE --archive FILE --trusted-key FILE --version VERSION --os linux --arch amd64 [--destination NEW_DIRECTORY]")
	}
	flags := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	manifest := flags.String("manifest", "", "signed canonical manifest")
	signature := flags.String("signature", "", "detached raw Ed25519 signature")
	archive := flags.String("archive", "", "release archive")
	key := flags.String("trusted-key", "", "independently trusted public key PEM")
	version := flags.String("version", "", "required release version")
	targetOS := flags.String("os", "", "required target operating system")
	arch := flags.String("arch", "", "required target architecture")
	var destination string
	if args[0] == "extract" {
		flags.StringVar(&destination, "destination", "", "new destination under a protected existing parent")
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *manifest == "" || *signature == "" || *archive == "" || *key == "" || *version == "" || *targetOS == "" || *arch == "" || (args[0] == "extract" && destination == "") {
		return errors.New("release requires manifest, signature, archive, trusted-key, explicit version/os/arch, and a new destination for extract")
	}
	pub, err := release.ReadTrustedKey(*key)
	if err != nil {
		return errors.New("release trusted key rejected")
	}
	interrupt, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(interrupt, 10*time.Minute)
	defer cancel()
	expect := release.Expectation{Version: *version, OS: *targetOS, Arch: *arch}
	var result release.Manifest
	if args[0] == "extract" {
		result, err = release.Extract(ctx, *manifest, *signature, *archive, pub, expect, destination)
	} else {
		result, err = release.Verify(ctx, *manifest, *signature, *archive, pub, expect)
	}
	if err != nil {
		return fmt.Errorf("release %s failed: %w", args[0], err)
	}
	if err = json.NewEncoder(out).Encode(struct {
		Operation string           `json:"operation"`
		Manifest  release.Manifest `json:"manifest"`
	}{args[0], result}); err != nil {
		return fmt.Errorf("release %s succeeded but receipt could not be written", args[0])
	}
	return nil
}
