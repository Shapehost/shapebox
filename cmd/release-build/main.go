package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/releasebuild"
	"os"
	"time"
)

func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "release build failed; verify clean source, toolchain, protected key and new output directory")
		os.Exit(1)
	}
}
func run() error {
	var o releasebuild.Options
	flag.StringVar(&o.Repository, "repository", ".", "clean source repository root")
	flag.StringVar(&o.OutputDir, "output", "", "new private output directory outside source")
	flag.StringVar(&o.Version, "version", "", "release vSemVer")
	flag.StringVar(&o.SigningKeyFile, "signing-key-file", "", "protected external PKCS8 PEM")
	flag.StringVar(&o.GoBinary, "go", "go", "Go 1.27.3 executable")
	flag.Parse()
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	r, e := releasebuild.Build(ctx, o)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}
