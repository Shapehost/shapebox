// Lab-only stream fault client for the installed M3 fault matrix (LW2) cases
// B1 (desktop attach probe after a browser kill), L3 (PTY lost response),
// U1 (deterministic PTY UNKNOWN) and J2 (file-stream journal: stage, commit,
// status). It is driven by scripts/lab/lw2_stream_faults.py and never runs on
// its own judgement: each mode does one fixed sequence and prints one JSON
// object per stage on stdout. Cookies, CSRF tokens, tickets, writer leases and
// terminal bytes stay in memory; only stage names, identities, sequence
// numbers, close codes and typed error codes are printed.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

var (
	errInvalid = errors.New("invalid input")
	hexID      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	runPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{7,62}$`)
	markerPath = regexp.MustCompile(`^/tmp/lw2-l3-[0-9a-f]{32}$`)
)

type options struct {
	mode, origin, ca, state, project, machine, run string
	terminal, epoch, marker, request, input, name  string
	transfer                                       string
	sequence                                       uint64
	deadline, interval                             time.Duration
}

// emit writes one bounded JSON line. A failed write is fatal: the driver must
// never act on a stage it could not see.
func emit(w io.Writer, v map[string]any) {
	b, e := json.Marshal(v)
	if e != nil || len(b) > 16384 {
		panic("stage record invalid")
	}
	if _, e = w.Write(append(b, '\n')); e != nil {
		panic("stage record not written")
	}
}

func parse(args []string) (options, error) {
	var o options
	f := flag.NewFlagSet("lw2-stream-fault-client", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.mode, "mode", "", "b1-probe, l3-send, l3-replay, u1, j2-stage, j2-commit, j2-status, j2-release")
	f.StringVar(&o.origin, "origin", "", "https://127.0.0.1:PORT")
	f.StringVar(&o.ca, "ca-file", "", "CA file")
	f.StringVar(&o.state, "state-dir", "", "CLI state directory")
	f.StringVar(&o.project, "project", "", "project ID")
	f.StringVar(&o.machine, "machine", "", "machine ID")
	f.StringVar(&o.run, "run", "", "run ID")
	f.StringVar(&o.terminal, "terminal", "", "l3-replay: terminal ID")
	f.StringVar(&o.epoch, "epoch", "", "l3-replay: agent epoch")
	f.StringVar(&o.marker, "marker", "", "l3-replay: guest marker path")
	f.Uint64Var(&o.sequence, "sequence", 0, "l3-replay: pending sequence")
	f.StringVar(&o.request, "request", "", "j2-stage: vmctl-style request ID (32 hex)")
	f.StringVar(&o.input, "input", "", "j2-stage: private input file")
	f.StringVar(&o.name, "name", "", "j2-stage: guest basename")
	f.StringVar(&o.transfer, "transfer", "", "j2-commit, j2-status, j2-release: transfer ID")
	f.DurationVar(&o.deadline, "deadline", 0, "b1-probe: probe window")
	f.DurationVar(&o.interval, "interval", 0, "b1-probe: attempt interval")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return o, errInvalid
	}
	return o, o.validate()
}

func (o options) validate() error {
	if validOrigin(o.origin) != nil || o.ca == "" || o.state == "" || !hexID.MatchString(o.project) || !hexID.MatchString(o.machine) {
		return errInvalid
	}
	empty := func(v ...string) bool {
		for _, s := range v {
			if s != "" {
				return false
			}
		}
		return true
	}
	noReplay := empty(o.terminal, o.epoch, o.marker) && o.sequence == 0
	noFiles := empty(o.request, o.input, o.name, o.transfer)
	noProbe := o.deadline == 0 && o.interval == 0
	switch o.mode {
	case "b1-probe":
		if !runPattern.MatchString(o.run) || !noReplay || !noFiles || o.deadline < 30*time.Second || o.deadline > 300*time.Second || o.interval < 16*time.Second || o.interval > 60*time.Second {
			return errInvalid
		}
	case "l3-send", "u1":
		if !runPattern.MatchString(o.run) || !noReplay || !noFiles || !noProbe {
			return errInvalid
		}
	case "l3-replay":
		if !runPattern.MatchString(o.run) || !hexID.MatchString(o.terminal) || !hexID.MatchString(o.epoch) || !markerPath.MatchString(o.marker) || o.sequence < 1 || o.sequence >= 1<<53 || !noFiles || !noProbe {
			return errInvalid
		}
	case "j2-stage":
		if o.run != "" || !noReplay || !noProbe || !hexID.MatchString(o.request) || o.input == "" || !regexp.MustCompile(`^lw2-j2-[0-9a-f]{16}$`).MatchString(o.name) || o.transfer != "" {
			return errInvalid
		}
	case "j2-commit", "j2-status", "j2-release":
		if o.run != "" || !noReplay || !noProbe || !empty(o.request, o.input, o.name) || !hexID.MatchString(o.transfer) {
			return errInvalid
		}
	default:
		return errInvalid
	}
	return nil
}

func run(ctx context.Context, o options, out io.Writer) error {
	if o.mode == "j2-stage" || o.mode == "j2-commit" || o.mode == "j2-status" || o.mode == "j2-release" {
		return files(ctx, o, out)
	}
	c, e := dial(o)
	if e != nil {
		return e
	}
	switch o.mode {
	case "b1-probe":
		return probeDesktop(ctx, c, o, out, time.Now, time.Sleep)
	case "l3-send":
		return l3Send(ctx, c, o, out, os.Stdin)
	case "l3-replay":
		return l3Replay(ctx, c, o, out)
	case "u1":
		return u1(ctx, c, o, out)
	}
	return errInvalid
}

func main() {
	o, e := parse(os.Args[1:])
	if e != nil {
		fmt.Fprintln(os.Stderr, "refused: invalid arguments")
		os.Exit(2)
	}
	stage := &stageWriter{w: os.Stdout}
	defer func() {
		if r := recover(); r != nil {
			emit(os.Stdout, map[string]any{"stage": "failed", "last_stage": stage.last, "error": "assertion_failed"})
			os.Exit(1)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if e = run(ctx, o, stage); e != nil {
		emit(os.Stdout, map[string]any{"stage": "failed", "last_stage": stage.last, "error": failure(e)})
		os.Exit(1)
	}
}

// stageWriter remembers the last stage printed, for the failure record.
type stageWriter struct {
	w    io.Writer
	last string
}

func (s *stageWriter) Write(b []byte) (int, error) {
	var v struct {
		Stage string `json:"stage"`
	}
	if json.Unmarshal(b, &v) == nil {
		s.last = v.Stage
	}
	return s.w.Write(b)
}

// failure maps an error to a fixed token: no server text, path or secret.
func failure(e error) string {
	var api *apiError
	var cli *userclient.APIError
	var step *stepError
	switch {
	case errors.As(e, &step):
		return step.token
	case errors.As(e, &api), errors.As(e, &cli):
		return "api_refused"
	case errors.Is(e, errInvalid):
		return "invalid_input"
	case errors.Is(e, context.DeadlineExceeded):
		return "deadline"
	}
	return "transport_failed"
}

type stepError struct{ token string }

func (e *stepError) Error() string { return e.token }
func fail(token string) error      { return &stepError{token} }
