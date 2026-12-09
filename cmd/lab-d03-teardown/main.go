// Command lab-d03-teardown is the one-run, exact-allowlisted teardown of the
// retained d03d installation on lab02. See docs/runbooks/retained-d03-installation-teardown.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/d03teardown"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "lab-d03-teardown:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: lab-d03-teardown allowlist | plan --boot-id ID | apply --manifest-sha256 SHA | parent-compare --before FILE --after FILE")
	}
	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	boot := flags.String("boot-id", "", "exact current boot id")
	manifest := flags.String("manifest-sha256", "", "reviewed manifest sha256")
	before := flags.String("before", "", "parent observation before teardown")
	after := flags.String("after", "", "parent observation after teardown")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errors.New("invalid arguments")
	}
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	only := func(names ...string) error {
		want := map[string]bool{}
		for _, n := range names {
			want[n] = true
			if !set[n] {
				return fmt.Errorf("%s requires --%s", mode, n)
			}
		}
		for n := range set {
			if !want[n] {
				return fmt.Errorf("%s does not accept --%s", mode, n)
			}
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	switch mode {
	case "allowlist":
		if err := only(); err != nil {
			return err
		}
		d03teardown.PrintAllowlist(out)
		return nil
	case "parent-compare":
		if err := only("before", "after"); err != nil {
			return err
		}
		b, err := readBounded(*before)
		if err != nil {
			return err
		}
		a, err := readBounded(*after)
		if err != nil {
			return err
		}
		c, err := d03teardown.CompareParent(b, a)
		if werr := d03teardown.WriteJSON(out, c); werr != nil {
			return werr
		}
		return err
	case "plan", "apply":
	default:
		return errors.New("unknown mode")
	}
	host, err := d03teardown.NewHost()
	if err != nil {
		return err
	}
	env := d03teardown.Production(host)
	if mode == "plan" {
		if err = only("boot-id"); err != nil {
			return err
		}
		d03teardown.PrintAllowlist(out)
		sha, m, err := env.Plan(ctx, *boot)
		if err != nil {
			return err
		}
		type row struct {
			Source  string `json:"source"`
			Target  string `json:"target"`
			Present bool   `json:"present"`
			Paths   int    `json:"inventory_paths"`
		}
		rows := []row{}
		for _, e := range m.Entries {
			rows = append(rows, row{e.Source, e.Target, e.Present, len(e.Inventory)})
		}
		return d03teardown.WriteJSON(out, map[string]any{"manifest": d03teardown.StateDir + "/manifest.json", "manifest_sha256": sha, "entries": rows, "install_file_drift": m.InstallFileDrift, "install_secret_inputs_unhashed": m.InstallSecretInputs, "orphaned_ownership_after_account_removal": m.OrphanedOwnership, "applied": false})
	}
	if err = only("manifest-sha256"); err != nil {
		return err
	}
	r, err := env.Apply(ctx, *manifest)
	if err != nil {
		return err
	}
	return d03teardown.WriteJSON(out, r)
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err == nil && len(b) > 1<<20 {
		err = errors.New("parent observation exceeds bound")
	}
	return b, err
}
