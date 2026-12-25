package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/releasebuild"
	"os"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "release build failed; verify clean source, toolchain, protected key, review pins and new output directory")
		// Supply-chain refusals (for example a linked module without a recognizable license
		// file) carry a non-secret reason the operator must act on.
		var sc *releasebuild.SupplyChainError
		if errors.As(e, &sc) {
			fmt.Fprintln(os.Stderr, sc.Error())
		}
		os.Exit(1)
	}
}

// options registers the command's flags on fs.
func options(fs *flag.FlagSet) *releasebuild.Options {
	o := new(releasebuild.Options)
	fs.StringVar(&o.Repository, "repository", ".", "clean source repository root")
	fs.StringVar(&o.OutputDir, "output", "", "new private output directory outside source")
	fs.StringVar(&o.Version, "version", "", "release vSemVer")
	fs.StringVar(&o.SigningKeyFile, "signing-key-file", "", "protected external PKCS8 PEM")
	fs.StringVar(&o.GoBinary, "go", "go", "Go 1.27.3 executable")
	fs.StringVar(&o.Compat, "compat", "", "tracked repository-relative compatibility declaration; empty ships no compat.json")
	fs.IntVar(&o.ManifestFormat, "manifest-format", release.Format, "signed manifest format: only 4 (product shapebox; verifiers require one SBOM per binary, LICENSE, NOTICE and THIRD_PARTY_NOTICES). Formats 1-3 are pre-rename releases: build them with release-build at a pre-rename commit")
	// An explicit empty value must never disable a reviewed build. The
	// builder checks the format and requires all three pins together.
	pin := func(name string, dst *string, help string) {
		fs.Func(name, help+" (supply all three --expected-* flags together)", func(value string) error {
			if value == "" || *dst != "" {
				return errors.New("expected a single nonempty value")
			}
			*dst = value
			return nil
		})
	}
	pin("expected-source-commit", &o.ExpectedSourceCommit, "reviewed source commit")
	pin("expected-archive-sha256", &o.ExpectedArchiveSHA256, "reviewed release archive SHA-256")
	pin("expected-key-id", &o.ExpectedKeyID, "reviewed publisher public key ID")
	return o
}

func run() error {
	o := options(flag.CommandLine)
	flag.Parse()
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	r, e := releasebuild.Build(ctx, *o)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}
