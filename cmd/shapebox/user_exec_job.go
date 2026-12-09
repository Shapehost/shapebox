package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

// isExecJobAction lists the long-running guest exec commands:
//
//	exec-job-start  --command-stdin [--wait]  start a job from private JSON
//	exec-job-status --job ID                  latest state and output tails
//	exec-job-cancel --job ID                  request cancellation
//	exec-job-wait   --job ID                  poll until the job is final
func isExecJobAction(action string) bool {
	return action == "exec-job-start" || action == "exec-job-status" || action == "exec-job-cancel" || action == "exec-job-wait"
}

func userExecJobCommand(args []string, input io.Reader, out io.Writer) error {
	action := args[0]
	flags := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	home, _ := os.UserHomeDir()
	origin := flags.String("origin", "", "control plane HTTPS origin")
	state := flags.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private user client state directory")
	ca := flags.String("ca-file", "", "custom CA PEM")
	dev := flags.Bool("dev-loopback", false, "allow literal loopback HTTP only")
	project := flags.String("project", "", "project ID")
	machine := flags.String("machine", "", "machine ID")
	request := flags.String("request", "", "stable local request name; reuse for exact retries (exec-job-start)")
	commandStdin := flags.Bool("command-stdin", false, "read private job JSON from redirected standard input (exec-job-start)")
	job := flags.String("job", "", "guest exec job ID")
	wait := flags.Bool("wait", false, "after exec-job-start, poll until the job is final")
	timeout := flags.Duration("timeout", 2*time.Minute, "bounded command duration, maximum 7h (waiting longer than this never affects the job)")
	interval := flags.Duration("interval", 3*time.Second, "status poll interval 1s..30s")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return errors.New("invalid exec job command flags")
	}
	if *timeout < time.Second || *timeout > guestexecjob.MaxRuntimeCeiling+time.Hour || *interval < time.Second || *interval > 30*time.Second {
		return errors.New("timeout must be 1s..7h and interval 1s..30s")
	}
	start := action == "exec-job-start"
	if start != *commandStdin || (start && (*request == "" || *job != "")) || (!start && (*job == "" || *request != "")) || (*wait && !start) {
		return errors.New("exec-job-start requires --command-stdin and --request; status, cancel and wait require --job")
	}
	var in userclient.ExecJobInput
	if start {
		if file, ok := input.(*os.File); ok {
			info, err := file.Stat()
			if err != nil || info.Mode()&os.ModeCharDevice != 0 {
				return errors.New("redirect private exec job JSON; terminal echo is not allowed")
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		raw, err := readBoundedInput(ctx, input, 32769)
		cancel()
		if err != nil || len(raw) > 32768 || !utf8.Valid(raw) {
			return errors.New("invalid or oversized exec job input")
		}
		// Defaults: root cwd, ten-minute runtime, 4 KiB tails per stream.
		in = userclient.ExecJobInput{Env: []string{}, Cwd: "/", MaxRuntimeMS: 600000, TailBytes: 4096}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&in) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			return errors.New("invalid exec job JSON")
		}
	}
	c, err := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	print := func(data json.RawMessage) error {
		var formatted any
		if json.Unmarshal(data, &formatted) != nil {
			return errors.New("invalid API result")
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(formatted)
	}
	var data json.RawMessage
	switch action {
	case "exec-job-start":
		data, err = c.ExecJobStart(ctx, *request, *project, *machine, in)
		if err != nil || !*wait {
			break
		}
		var admitted struct {
			Job machines.ExecJobRecord `json:"job"`
		}
		if json.Unmarshal(data, &admitted) != nil || !guestexecjob.ValidID(admitted.Job.ID) {
			return errors.New("invalid exec job admission")
		}
		data, err = c.WaitExecJob(ctx, *project, *machine, admitted.Job.ID, *interval)
	case "exec-job-status":
		data, err = c.ExecJobStatus(ctx, *project, *machine, *job)
	case "exec-job-cancel":
		data, err = c.ExecJobCancel(ctx, *project, *machine, *job)
	case "exec-job-wait":
		data, err = c.WaitExecJob(ctx, *project, *machine, *job, *interval)
	}
	if err != nil {
		return err
	}
	return print(data)
}
