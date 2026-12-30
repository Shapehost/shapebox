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
	"regexp"
	"strconv"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

var decimalEpoch = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})$`)

func releaseCommand(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "verify-upgrade-candidate" {
		return verifyUpgradeCandidate(args[1:], out)
	}
	if len(args) == 0 || (args[0] != "verify" && args[0] != "extract" && args[0] != "verify-metadata") {
		return errors.New("usage: shapebox release verify|extract|verify-metadata --manifest FILE --signature FILE (--archive FILE or --metadata-dir DIRECTORY for verify-metadata) --trusted-key FILE --version VERSION --os linux --arch amd64 [--expected-source-commit COMMIT --expected-archive-sha256 SHA256] [--min-security-epoch N] [--destination NEW_DIRECTORY]\n   or: " + upgradeCandidateUsage)
	}
	flags := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	manifest := flags.String("manifest", "", "signed canonical manifest")
	signature := flags.String("signature", "", "detached raw Ed25519 signature")
	var archive, metadataDir string
	if args[0] == "verify-metadata" {
		flags.StringVar(&metadataDir, "metadata-dir", "", "absolute directory containing only the release metadata")
	} else {
		flags.StringVar(&archive, "archive", "", "release archive")
	}
	key := flags.String("trusted-key", "", "independently trusted public key PEM")
	version := flags.String("version", "", "required release version")
	targetOS := flags.String("os", "", "required target operating system")
	arch := flags.String("arch", "", "required target architecture")
	var commit, digest string
	pin := func(dst *string) func(string) error {
		return func(value string) error {
			if *dst != "" || value == "" {
				return errors.New("release review pins must be nonempty and supplied once")
			}
			*dst = value
			return nil
		}
	}
	flags.Func("expected-source-commit", "independently reviewed source commit", pin(&commit))
	flags.Func("expected-archive-sha256", "independently reviewed archive SHA-256", pin(&digest))
	// --min-security-epoch is an optional floor the operator asserts
	// (docs/design/release-anti-rollback.md §3.6). A release below it is refused with
	// release_below_security_floor; one without compat.json has epoch 0. Without the
	// flag nothing is checked and the receipt is unchanged.
	minEpoch := flags.String("min-security-epoch", "", "refuse a release whose security epoch is below N")
	var destination string
	if args[0] == "extract" {
		flags.StringVar(&destination, "destination", "", "new destination under a protected existing parent")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return errors.New("invalid release flags")
	}
	if (commit == "") != (digest == "") {
		return errors.New("supply --expected-source-commit and --expected-archive-sha256 together")
	}
	if flags.NArg() != 0 || *manifest == "" || *signature == "" || (archive == "" && metadataDir == "") || *key == "" || *version == "" || *targetOS == "" || *arch == "" || (args[0] == "extract" && destination == "") {
		return errors.New("release requires manifest, signature, archive (metadata-dir for verify-metadata), trusted-key, explicit version/os/arch, and a new destination for extract")
	}
	floor := 0
	minEpochSet := false
	flags.Visit(func(f *flag.Flag) { minEpochSet = minEpochSet || f.Name == "min-security-epoch" })
	// An explicitly empty value (an unset shell variable) is refused, not read as
	// "no floor": the operator asked for a check.
	if minEpochSet {
		if !decimalEpoch.MatchString(*minEpoch) {
			return errors.New("release --min-security-epoch must be a decimal integer from 0 to 65535")
		}
		floor, _ = strconv.Atoi(*minEpoch)
		if floor > release.MaxSecurityEpoch {
			return errors.New("release --min-security-epoch must be a decimal integer from 0 to 65535")
		}
	}
	pub, err := release.ReadTrustedKey(*key)
	if err != nil {
		return errors.New("release trusted key rejected")
	}
	interrupt, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(interrupt, 10*time.Minute)
	defer cancel()
	expect := release.Expectation{Version: *version, OS: *targetOS, Arch: *arch, MinSecurityEpoch: floor,
		ExpectedSourceCommit: commit, ExpectedArchiveSHA256: digest}
	if args[0] == "verify-metadata" {
		receipt, err := release.VerifyMetadata(ctx, *manifest, *signature, metadataDir, pub, expect)
		if err != nil {
			return fmt.Errorf("release verify-metadata failed: %w", err)
		}
		if err := json.NewEncoder(out).Encode(receipt); err != nil {
			return errors.New("release verify-metadata succeeded but receipt could not be written")
		}
		return nil
	}
	var result release.Manifest
	var compat *release.CompatRecord
	if args[0] == "extract" {
		result, compat, err = release.ExtractWithCompat(ctx, *manifest, *signature, archive, pub, expect, destination)
	} else {
		result, compat, err = release.VerifyWithCompat(ctx, *manifest, *signature, archive, pub, expect)
	}
	if err != nil {
		return fmt.Errorf("release %s failed: %w", args[0], err)
	}
	// compat is omitted for a release without share/shapebox/compat.json, so
	// that receipt is byte-identical to the one before slice U1. Such a release still
	// verifies, but it can never be a node-service upgrade target
	// (docs/design/node-service-upgrade.md §3.2).
	if err = json.NewEncoder(out).Encode(struct {
		Operation string                `json:"operation"`
		Manifest  release.Manifest      `json:"manifest"`
		Compat    *release.CompatRecord `json:"compat,omitempty"`
	}{args[0], result, compat}); err != nil {
		return fmt.Errorf("release %s succeeded but receipt could not be written", args[0])
	}
	return nil
}
