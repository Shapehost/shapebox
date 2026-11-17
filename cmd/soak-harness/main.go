// Command soak-harness drives a mixed workload against a control-plane API,
// records metrics over time, checks for leaks after a drain, and renders
// capacity/latency reports. See docs/runbooks/soak.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ccycv/agents-cloud/internal/soak"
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
		return 2, errors.New("use: run --config FILE | report --run DIR [--format md|json] | check-config --config FILE")
	}
	flags := flag.NewFlagSet("soak-harness "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("config", "", "soak configuration JSON")
	runDir := flags.String("run", "", "recorded run directory")
	format := flags.String("format", "md", "report output format: md or json")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return 2, errors.New("invalid arguments")
	}
	switch args[0] {
	case "check-config":
		if _, err := soak.LoadConfig(*config); err != nil {
			return 2, err
		}
		fmt.Fprintln(out, "configuration valid")
		return 0, nil
	case "report":
		if *runDir == "" || (*format != "md" && *format != "json") {
			return 2, errors.New("report requires --run DIR and --format md|json")
		}
		r, err := soak.BuildReport(*runDir)
		if err != nil {
			return 2, err
		}
		if err = soak.WriteReport(*runDir, r); err != nil {
			return 2, err
		}
		if *format == "json" {
			b, _ := os.ReadFile(*runDir + "/" + soak.ReportJSON)
			out.Write(b)
		} else {
			fmt.Fprint(out, soak.Markdown(r))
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

func verdict(r soak.Report) int {
	if r.Pass {
		return 0
	}
	return 1
}
