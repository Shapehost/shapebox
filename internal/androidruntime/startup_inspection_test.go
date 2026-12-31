package androidruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

type sizedInspectRunner struct {
	*fakeRunner
	before, after int
	fault         string
}

func (r sizedInspectRunner) Run(ctx context.Context, bin string, args ...string) ([]byte, error) {
	raw, err := r.fakeRunner.Run(ctx, bin, args...)
	if err != nil || bin != "/usr/bin/docker" || args[0] != "inspect" {
		return raw, err
	}
	size := r.before
	n := count(r.fakeRunner, "inspect")
	if n == 1 && r.fault == "missing_running" {
		raw = bytes.Replace(raw, []byte(`"Running":false`), []byte(`"ignored":false`), 1)
	}
	if n == 2 {
		size = r.after
		switch r.fault {
		case "changed":
			raw = bytes.Replace(raw, []byte(r.c.ID), bytes.Repeat([]byte("b"), 64), 1)
		case "duplicate_id":
			raw = bytes.Replace(raw, []byte(`[{`), []byte(`[{"ID":"other",`), 1)
		case "duplicate_pid":
			raw = bytes.Replace(raw, []byte(`"Pid":42`), []byte(`"Pid":24,"Pid":42`), 1)
		case "reuse_epoch":
			raw = bytes.Replace(raw, []byte(`"Pid":42`), []byte(`"Pid":43`), 1)
		case "missing_time":
			raw = bytes.Replace(raw, []byte(`"StartedAt"`), []byte(`"unused"`), 1)
		case "malformed":
			return []byte("private malformed output"), nil
		case "failed":
			return []byte("private output"), errors.New("private diagnostic")
		}
	}
	// Unrelated fields, a spoofed count and trailing whitespace all contribute
	// to length. None may change the report schema or supply a count.
	raw = bytes.Replace(raw, []byte(`[{`), []byte(`[{"inspectBytes":1,"extra":"private payload",`), 1)
	if len(raw) >= size {
		return nil, errors.New("invalid inspection fixture size")
	}
	raw = append(raw, bytes.Repeat([]byte(" "), size-len(raw)-1)...)
	return append(raw, '\n'), nil
}

func TestStartupInspectionSizes(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after int
	}{
		{"before_limit", 65536, 8191},
		{"after_limit", 8192, 65536},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeRunner{}
			r := sizedInspectRunner{fakeRunner: f, before: tc.before, after: tc.after}
			var sample startupInspection
			err := startWithInspection(t.Context(), r, &sample)
			want := sha256.Sum256([]byte(strings.Repeat("a", 64) + "\n42\n2026-11-16T01:00:00.123456789Z"))
			if err != nil || sample.before != tc.before || sample.after != tc.after || sample.epoch != hex.EncodeToString(want[:]) ||
				count(f, "inspect") != 2 || count(f, "start") != 1 {
				t.Fatal("expected exactly the two full inspection sizes and product epoch")
			}
			measured := sample
			if id, _, err := textStartupRunner(t.Context(), r, sample.epoch); err != nil || id != f.c.ID || sample != measured {
				t.Fatal("helper failed to fence the measured incarnation")
			}
			f.calls = nil
			err = startWithInspection(t.Context(), r, &sample)
			if err != nil || sample != (startupInspection{epoch: measured.epoch}) || count(f, "start") != 0 || count(f, "inspect") != 2 {
				t.Fatal("reuse must preserve the epoch and discard both sizes")
			}
		})
	}
}

func TestStartupInspectionRefusesUnconfirmedStart(t *testing.T) {
	for _, fault := range []string{"oversize_before", "oversize_after", "changed", "failed", "malformed", "start", "missing_running", "duplicate_id", "duplicate_pid", "missing_time"} {
		t.Run(fault, func(t *testing.T) {
			f := &fakeRunner{fail: fault}
			r := sizedInspectRunner{fakeRunner: f, before: 8192, after: 8193, fault: fault}
			switch fault {
			case "oversize_before":
				r.before = maxCommandOutput + 1
			case "oversize_after":
				r.after = maxCommandOutput + 1
			}
			sample := startupInspection{before: 100, after: 200, epoch: strings.Repeat("a", 64)}
			err := startWithInspection(t.Context(), r, &sample)
			if !errors.Is(err, ErrUnconfirmed) || strings.Contains(err.Error(), "private") || sample != (startupInspection{}) {
				t.Fatal("failed startup exposed diagnostics or retained measurements")
			}
			if (fault == "oversize_before" || fault == "missing_running") && count(f, "start") != 0 {
				t.Fatal("started after incomplete pre-start evidence")
			}
		})
	}
}

func TestStartupInspectionRejectsRestartDuringADB(t *testing.T) {
	for _, change := range []string{"id", "pid", "start", "missing", "stopped"} {
		t.Run(change, func(t *testing.T) {
			f := &fakeRunner{}
			var sample startupInspection
			if err := startWithInspection(t.Context(), f, &sample); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "id":
				f.c.ID = strings.Repeat("b", 64)
			case "pid":
				f.c.State.Pid++
			case "start":
				f.c.State.StartedAt = "2026-11-16T01:00:00.123456790Z"
			case "missing":
				sample.epoch = ""
			case "stopped":
				f.c.State.Running = false
			}
			id, run, err := textStartupRunner(t.Context(), f, sample.epoch)
			if !errors.Is(err, ErrUnconfirmed) || id != "" || run != nil || count(f, "exec") != 0 {
				t.Fatal("allowed helper setup on an unrelated incarnation")
			}
		})
	}
}

func TestUncertainStartAndRunningReuseCannotProduceAPair(t *testing.T) {
	f := &fakeRunner{fail: "start"}
	r := sizedInspectRunner{fakeRunner: f, before: 8192, after: 8193}
	var sample startupInspection
	if err := startWithInspection(t.Context(), r, &sample); err == nil || !f.c.State.Running || sample != (startupInspection{}) {
		t.Fatal("lost start response was credited")
	}
	f.fail, f.calls = "", nil
	if err := startWithInspection(t.Context(), r, &sample); err != nil || sample.epoch == "" || sample.before != 0 || sample.after != 0 {
		t.Fatal("replaying an uncertain start must not manufacture a pair")
	}
	r.fault, f.calls = "reuse_epoch", nil
	if err := startWithInspection(t.Context(), r, &sample); !errors.Is(err, ErrUnconfirmed) || sample != (startupInspection{}) || count(f, "start") != 0 {
		t.Fatal("same-ID restart during running reuse was accepted")
	}
}
