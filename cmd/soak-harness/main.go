// Command soak-harness drives a mixed workload against a control-plane API,
// records metrics over time, checks for leaks and state loss after a drain,
// and renders capacity/latency reports. It also combines concurrent runs
// into one leak judgment and takes read-only kernel-object inventories on a
// node. See docs/runbooks/soak.md.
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
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/soak"
)

func main() {
	code, err := run(os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "soak-harness:", err)
	}
	os.Exit(code)
}

// run returns exit code 0 for a passing report, 1 for a failing report and
// 2 for usage or execution errors.
func run(args []string, out io.Writer) (int, error) {
	if len(args) == 0 {
		return 2, errors.New(usage)
	}
	flags := flag.NewFlagSet("soak-harness "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("config", "", "soak configuration JSON")
	var runs multi
	flags.Var(&runs, "run", "recorded run directory (repeat for combine)")
	format := flags.String("format", "md", "report output format: md or json")
	outDir := flags.String("out", "", "combine: directory for the combined report; inventory: output file")
	node := flags.String("node", "", "inventory: node label")
	root := flags.String("root", "/", "inventory: filesystem root to read")
	baseline := flags.String("baseline", "", "inventory-compare: baseline inventory file")
	final := flags.String("final", "", "inventory-compare: final inventory file")
	var gap, checkpointGap, browserGap, pressureGap, spread time.Duration
	var requireOverlap bool
	if args[0] == "plan" {
		flags.DurationVar(&spread, "start-spread", 0, "time between first and last steady start")
	}
	if args[0] == "report" || args[0] == "combine" {
		flags.BoolFunc("require-snapshot-pressure-overlap", "require overlapping client snapshot waits during pressure", func(raw string) error {
			if requireOverlap || raw != "true" {
				return errors.New("invalid or duplicate overlap requirement")
			}
			requireOverlap = true
			return nil
		})
		flags.Func("pressure-max-gap", "maximum gap between successful storage pressure commands in the shared workload", func(raw string) error {
			d, err := time.ParseDuration(raw)
			if err != nil || pressureGap != 0 || d <= 0 {
				return errors.New("invalid or duplicate pressure gap")
			}
			pressureGap = d
			return nil
		})
		flags.Func("browser-max-gap", "maximum gap between verified completions of each configured browser kind", func(raw string) error {
			d, err := time.ParseDuration(raw)
			if err != nil || browserGap != 0 || d <= 0 {
				return errors.New("invalid or duplicate browser gap")
			}
			browserGap = d
			return nil
		})
		flags.Func("checkpoint-max-gap", "maximum gap between checkpoint completions per enabled run", func(raw string) error {
			d, err := time.ParseDuration(raw)
			if err != nil || checkpointGap != 0 || d <= 0 {
				return errors.New("invalid or duplicate checkpoint gap")
			}
			checkpointGap = d
			return nil
		})
		flags.Func("coverage-72h-max-gap", "require 72h shared coverage with this maximum scrape gap", func(raw string) error {
			d, err := time.ParseDuration(raw)
			if err != nil || gap != 0 || d <= 0 || d >= 72*time.Hour {
				return errors.New("invalid or duplicate maximum gap")
			}
			gap = d
			return nil
		})
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return 2, errors.New("invalid arguments")
	}
	runDir := ""
	if len(runs) == 1 {
		runDir = runs[0]
	}
	switch args[0] {
	case "combine":
		if len(runs) < 2 || (*format != "md" && *format != "json") {
			return 2, errors.New("combine requires --run DIR at least twice and --format md|json")
		}
		r, err := soak.Combine(runs)
		if err != nil {
			return 2, err
		}
		if pressureGap != 0 {
			r.RequirePressureCoverage(pressureGap)
		}
		if checkpointGap != 0 {
			r.RequireCheckpointCoverage(checkpointGap)
		}
		if browserGap != 0 {
			r.RequireBrowserCoverage(browserGap)
		}
		if gap != 0 {
			r.Require72HourCoverage(gap)
		}
		if requireOverlap {
			r.RequireSnapshotPressureOverlap()
		}
		if *outDir != "" {
			for _, d := range runs {
				if filepath.Clean(d) == filepath.Clean(*outDir) {
					return 2, errors.New("--out must not be one of the run directories")
				}
			}
			if err = os.MkdirAll(*outDir, 0o700); err != nil {
				return 2, err
			}
			if err = soak.WriteReport(*outDir, r); err != nil {
				return 2, err
			}
		}
		if err = printReport(out, r, *format); err != nil {
			return 2, err
		}
		return verdict(r), nil
	case "inventory":
		// Without root, other users' /proc/PID/ns/net links are unreadable
		// and silently skipped: a node inventory would miss the network
		// namespaces the platform's (root) processes hold.
		if filepath.Clean(*root) == "/" && geteuid() != 0 {
			return 2, errors.New("inventory of a node (--root /) must run as root")
		}
		inv, err := soak.CollectInventory(*root, *node)
		if err != nil {
			return 2, err
		}
		if *outDir != "" {
			if err = soak.WriteInventory(*outDir, inv); err != nil {
				return 2, err
			}
			return 0, nil
		}
		b, _ := json.MarshalIndent(inv, "", "  ")
		out.Write(append(b, '\n'))
		return 0, nil
	case "inventory-compare":
		if *baseline == "" || *final == "" {
			return 2, errors.New("inventory-compare requires --baseline FILE and --final FILE")
		}
		var invs [2]soak.Inventory
		for i, p := range []string{*baseline, *final} {
			inv, err := soak.ReadInventoryFile(p)
			if err != nil {
				return 2, err
			}
			invs[i] = inv
		}
		d := soak.CompareInventories(invs[0], invs[1])
		b, _ := json.MarshalIndent(d, "", "  ")
		out.Write(append(b, '\n'))
		if d.Status != soak.InventoryPass {
			return 1, nil
		}
		return 0, nil
	case "plan":
		cfg, err := soak.LoadConfig(*config)
		if err != nil {
			return 2, err
		}
		plan, err := cfg.Plan(spread)
		if err != nil {
			return 2, err
		}
		if err = json.NewEncoder(out).Encode(plan); err != nil {
			return 2, err
		}
		return 0, nil
	case "check-config":
		if _, err := soak.LoadConfig(*config); err != nil {
			return 2, err
		}
		fmt.Fprintln(out, "configuration valid")
		return 0, nil
	case "report":
		if runDir == "" || (*format != "md" && *format != "json") {
			return 2, errors.New("report requires one --run DIR and --format md|json")
		}
		r, err := soak.BuildReport(runDir)
		if err != nil {
			return 2, err
		}
		if pressureGap != 0 {
			r.RequirePressureCoverage(pressureGap)
		}
		if checkpointGap != 0 {
			r.RequireCheckpointCoverage(checkpointGap)
		}
		if browserGap != 0 {
			r.RequireBrowserCoverage(browserGap)
		}
		if gap != 0 {
			r.Require72HourCoverage(gap)
		}
		if requireOverlap {
			r.RequireSnapshotPressureOverlap()
		}
		if err = soak.WriteReport(runDir, r); err != nil {
			return 2, err
		}
		if err = printReport(out, r, *format); err != nil {
			return 2, err
		}
		return verdict(r), nil
	case "run":
		cfg, err := soak.LoadConfig(*config)
		if err != nil {
			return 2, err
		}
		// The first SIGINT/SIGTERM ends the steady phase; the runner still
		// drains what it created. Restoring default handling afterwards lets a
		// second signal abort the drain immediately.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		go func() {
			<-ctx.Done()
			stop()
		}()
		rec, err := soak.OpenRecorder(cfg.OutputDirectory)
		if err != nil {
			return 2, err
		}
		runID := soak.NewRunID()
		api, err := soak.NewUserAPI(ctx, cfg, runID)
		if err != nil {
			rec.Close()
			return 2, err
		}
		defer api.Close()
		runner := &soak.Runner{Cfg: cfg, API: api, Rec: rec, Scraper: soak.NewScraper(cfg.KeepBucketsFor)}
		r, err := runner.Run(ctx, runID)
		if err != nil {
			return 2, err
		}
		fmt.Fprint(out, soak.Markdown(r))
		return verdict(r), nil
	}
	return 2, errors.New("unknown subcommand")
}

const usage = "use: run --config FILE | report --run DIR [--format md|json] [--coverage-72h-max-gap DURATION] [--browser-max-gap DURATION] [--checkpoint-max-gap DURATION] [--pressure-max-gap DURATION] [--require-snapshot-pressure-overlap] | combine --run DIR --run DIR... [--out DIR] [--format md|json] [--coverage-72h-max-gap DURATION] [--browser-max-gap DURATION] [--checkpoint-max-gap DURATION] [--pressure-max-gap DURATION] [--require-snapshot-pressure-overlap] | inventory --node NAME [--root DIR] [--out FILE] | inventory-compare --baseline FILE --final FILE | check-config --config FILE | plan --config FILE [--start-spread DURATION]"

// geteuid is os.Geteuid; tests replace it.
var geteuid = os.Geteuid

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string { return strings.Join(*m, ",") }

func (m *multi) Set(v string) error {
	if v == "" {
		return errors.New("empty value")
	}
	*m = append(*m, v)
	return nil
}

func printReport(out io.Writer, r soak.Report, format string) error {
	if format == "json" {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return err
		}
		_, err = out.Write(append(b, '\n'))
		return err
	}
	_, err := fmt.Fprint(out, soak.Markdown(r))
	return err
}

func verdict(r soak.Report) int {
	if r.Pass {
		return 0
	}
	return 1
}
