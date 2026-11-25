package guestexecjob

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
	"time"
)

func strictObservation(raw []byte) (Observation, bool) {
	var o Observation
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&o) != nil || d.Decode(&struct{}{}) != io.EOF {
		return Observation{}, false
	}
	return o, true
}

// FuzzObservationValidateFor checks acceptance of exec-job observations: the
// tails and counters originate in the untrusted guest's exec_job status, are
// reported by the node and validated again by the control plane. An accepted
// observation keeps tails within the command's tail_bytes, counters at least
// the tail lengths, truncation consistent with the counters, and exit codes
// only on the states that may carry one.
func FuzzObservationValidateFor(f *testing.F) {
	c := testCommand()
	h, _ := c.SHA256()
	at := time.Date(2026, 11, 18, 12, 0, 1, 0, time.UTC)
	exit := 0
	for _, o := range []Observation{
		{Version: Version, JobID: c.JobID, CommandSHA256: h, State: StateRunning, Stdout: []byte("out"), StdoutBytes: 3, AgentEpoch: "0123456789abcdef0123456789abcdef", ElapsedMS: 10, ObservedAt: at},
		{Version: Version, JobID: c.JobID, CommandSHA256: h, State: StateExited, ExitCode: &exit, Stdout: []byte("tail"), StdoutBytes: 400, Truncated: true, AgentEpoch: "0123456789abcdef0123456789abcdef", ElapsedMS: 40000, ObservedAt: at},
		{Version: Version, JobID: c.JobID, CommandSHA256: h, State: StateRejected, ErrorCode: ErrorUnsupportedByGuest, ObservedAt: at},
	} {
		raw, _ := json.Marshal(o)
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		o, ok := strictObservation(raw)
		if !ok || o.ValidateFor(c) != nil {
			return
		}
		if o.JobID != c.JobID || o.CommandSHA256 != h || o.ObservedAt.IsZero() {
			t.Fatal("accepted an observation of another command")
		}
		if len(o.Stdout) > c.TailBytes || len(o.Stderr) > c.TailBytes || o.StdoutBytes < int64(len(o.Stdout)) || o.StderrBytes < int64(len(o.Stderr)) {
			t.Fatalf("tails %d/%d counters %d/%d tail_bytes %d", len(o.Stdout), len(o.Stderr), o.StdoutBytes, o.StderrBytes, c.TailBytes)
		}
		if o.Truncated != (o.StdoutBytes > int64(len(o.Stdout)) || o.StderrBytes > int64(len(o.Stderr))) {
			t.Fatal("truncation inconsistent with counters")
		}
		if o.ExitCode != nil && (o.State == StateRunning || o.State == StateStartFailed || o.State == StateRejected || o.State == StateLost || o.State == StateUnknown) {
			t.Fatalf("exit code on %s", o.State)
		}
		if o.State == StateExited && (o.ExitCode == nil || *o.ExitCode < 0 || *o.ExitCode > 255) {
			t.Fatal("exited without a byte exit code")
		}
		back, _ := json.Marshal(o)
		again, ok := strictObservation(back)
		if !ok || again.ValidateFor(c) != nil {
			t.Fatal("accepted observation does not round trip")
		}
	})
}
