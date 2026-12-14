// Command resume-failure-summary reduces one bounded journalctl -o cat
// selection to diagnostic fields. It is not a recovery or replay receipt.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

const (
	maxEvents = 64
	maxLine   = 1024
	logTime   = "2006/01/02 15:04:05"
)

// Match the helper's exact v1 wire order. Re-encoding rejects aliases,
// duplicate keys, additional fields and ambiguous optional values.
type event struct {
	Version    int    `json:"version"`
	Event      string `json:"event"`
	Phase      string `json:"phase,omitempty"`
	Checkpoint string `json:"checkpoint_id"`
	Operation  string `json:"operation_id"`
	Digest     string `json:"command_sha256"`
	Stage      string `json:"stage"`
	Class      string `json:"class"`
	Probe      string `json:"probe,omitempty"`
	Errno      int    `json:"errno,omitempty"`
	ErrnoName  string `json:"errno_name,omitempty"`
	Message    string `json:"message,omitempty"`
}

type observation struct {
	LogTime string `json:"helper_local_time"`
	Phase   string `json:"phase,omitempty"`
	Stage   string `json:"stage"`
	Class   string `json:"class"`
	Probe   string `json:"probe,omitempty"`
	Errno   int    `json:"errno,omitempty"`
}

// The helper's standard logger writes directly or through the configured
// slog handler. Preserve the helper clock as printed (default has no zone).
func unwrap(line []byte) (string, []byte) {
	var stamp, msg string
	switch {
	case bytes.HasPrefix(line, []byte("{")):
		var entry struct {
			Time      string `json:"time"`
			Level     string `json:"level"`
			Msg       string `json:"msg"`
			Component string `json:"component"`
		}
		if json.Unmarshal(line, &entry) != nil || entry.Level != "INFO" || entry.Component != "helper" {
			return "", nil
		}
		canonical, err := json.Marshal(entry)
		if err != nil || !bytes.Equal(canonical, line) {
			return "", nil
		}
		stamp, msg = entry.Time, entry.Msg
	case bytes.HasPrefix(line, []byte("time=")):
		before, after, ok := strings.Cut(string(line), " level=INFO msg=")
		quoted, tail := strings.CutSuffix(after, " component=helper")
		if !ok || !tail {
			return "", nil
		}
		decoded, err := strconv.Unquote(quoted)
		if err != nil || strconv.Quote(decoded) != quoted {
			return "", nil
		}
		stamp, msg = before[len("time="):], decoded
	default:
		if len(line) <= len(logTime)+1 || line[len(logTime)] != ' ' {
			return "", nil
		}
		stamp = string(line[:len(logTime)])
		if t, err := time.Parse(logTime, stamp); err != nil || t.Format(logTime) != stamp {
			return "", nil
		}
		return stamp, line[len(logTime)+1:]
	}
	if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil || len(stamp) > 35 {
		return "", nil
	}
	return stamp, []byte(msg)
}

func collect(args []string, src io.Reader, dst io.Writer) bool {
	if len(args) != 4 || (args[0] != "ordinary" && args[0] != "transition") {
		return false
	}
	const limit = maxEvents * (maxLine + 1)
	raw, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil || len(raw) > limit || !bytes.HasSuffix(raw, []byte{'\n'}) {
		return false
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) > maxEvents {
		return false
	}
	out := struct {
		Scope  string        `json:"scope"`
		Kind   string        `json:"kind"`
		Events []observation `json:"events"`
	}{Scope: "helper_resume_diagnostics", Kind: args[0]}
	for _, line := range lines {
		if len(line) > maxLine {
			return false
		}
		stamp, body := unwrap(line)
		var e event
		if json.Unmarshal(body, &e) != nil || e.Checkpoint != args[1] || e.Operation != args[2] || e.Digest != args[3] {
			return false
		}
		canonical, err := json.Marshal(e)
		if err != nil || !bytes.Equal(canonical, body) {
			return false
		}
		report := machines.CheckpointResumeFailureReport{Version: e.Version, CheckpointID: e.Checkpoint, OperationID: e.Operation, CommandSHA256: e.Digest, Phase: e.Phase,
			Cause: hostruntime.FailureCause{Version: e.Version, Stage: e.Stage, Class: e.Class, Probe: e.Probe, Errno: e.Errno, ErrnoName: e.ErrnoName, Message: e.Message}}
		if args[0] == "transition" {
			if e.Event != "checkpoint_transition_resume_failure" {
				return false
			}
			report.AttemptKind = machines.ResumeAttemptTransition
		} else if e.Event != "checkpoint_resume_failure" {
			return false
		}
		if !report.Valid() {
			return false
		}
		out.Events = append(out.Events, observation{stamp, e.Phase, e.Stage, e.Class, e.Probe, e.Errno})
	}
	return json.NewEncoder(dst).Encode(out) == nil
}

func main() {
	if !collect(os.Args[1:], os.Stdin, os.Stdout) {
		fmt.Fprintln(os.Stderr, "resume failure summary refused")
		os.Exit(1)
	}
}
