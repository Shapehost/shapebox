package main

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const (
	machine    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	boot       = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	checkpoint = "cccccccccccccccccccccccccccccccc"
	operation  = "dddddddddddddddddddddddddddddddd"
	digest     = operation + checkpoint
	canary     = "private payload"
)

var (
	args = []string{"-machine-id", machine, "-boot-id", boot, "-from", "2026-01-01T00:00:00Z", "-until", "2026-01-01T00:01:00Z"}
	now  = time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)
)

func line(t *testing.T, item row) string {
	t.Helper()
	data, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

func fixture(t *testing.T, transition, structured bool) (row, row) {
	t.Helper()
	event := "checkpoint_resume_failure"
	fields := map[string]any{"version": 1, "checkpoint_id": checkpoint, "operation_id": operation, "command_sha256": digest, "stage": "network_probe", "class": "unknown", "probe": "dns-allow", "errno": 13, "errno_name": "EACCES", "message": canary}
	attrs := []any{"checkpoint_id", checkpoint, "operation_id", operation, "command_sha256", digest}
	if transition {
		event = "checkpoint_transition_resume_failure"
		fields["phase"] = "prepare"
		attrs = append(attrs, "attempt_kind", "transition", "phase", "prepare")
	}
	fields["event"] = event
	attrs = append(attrs, "cause", "helper", "stage", "network_probe", "class", "unknown", "probe", "dns-allow", "errno", 13, "errno_name", "EACCES", "message", canary)
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	var h, n bytes.Buffer
	if structured {
		slog.New(slog.NewJSONHandler(&h, nil)).With("component", "helper").Info(string(raw))
		slog.New(slog.NewJSONHandler(&n, nil)).With("component", "node-agent").Info(causeEvent, attrs...)
	} else {
		log.New(&h, "", log.LstdFlags).Print(string(raw))
		old := log.Writer()
		defer log.SetOutput(old)
		log.SetOutput(&n)
		slog.Info(causeEvent, attrs...)
	}
	first := row{Machine: machine, Boot: boot, Unit: helper, Cursor: "s=fixture;i=1", Timestamp: "1767225600000000", Monotonic: "1", Message: strings.TrimSuffix(h.String(), "\n")}
	second := first
	second.Unit, second.Cursor, second.Monotonic, second.Message = node, "s=fixture;i=2", "2", strings.TrimSuffix(n.String(), "\n")
	return first, second
}

func check(t *testing.T, input string, code int, want counts) {
	t.Helper()
	var output bytes.Buffer
	got := run(args, strings.NewReader(input), &output, now)
	if got != code {
		t.Fatalf("status %d want %d", got, code)
	}
	if got == 2 {
		if output.Len() != 0 {
			t.Fatal("partial output on invalid input")
		}
		return
	}
	raw, err := json.Marshal(want)
	if err != nil || output.String() != string(raw)+"\n" {
		t.Fatal("output differed from fixed counts")
	}
}

func TestDefaultAndStructuredLogs(t *testing.T) {
	for _, transition := range []bool{false, true} {
		for _, structured := range []bool{false, true} {
			first, second := fixture(t, transition, structured)
			check(t, line(t, first)+line(t, second), 0, counts{Helper: 1, Node: 1, Matched: 1})
		}
	}
}

func TestRotationAndOrdering(t *testing.T) {
	a, b := fixture(t, false, false)
	h, n := line(t, a), line(t, b)
	check(t, h, 1, counts{Helper: 1, HelperOnly: 1})
	check(t, n, 1, counts{Node: 1, NodeOnly: 1})
	check(t, n+h, 2, counts{})
	check(t, h+h+n, 2, counts{})
	b.Cursor = "s=rotated;i=1"
	check(t, h+n+line(t, b), 1, counts{Helper: 1, Node: 2, Matched: 1, NodeOnly: 1})
	b.Message = strings.Split(b.Message, " cause=")[0] + " cause=unavailable"
	check(t, h+line(t, b), 1, counts{Helper: 1, Node: 1, HelperOnly: 1, Unavailable: 1})
}

func TestMatchingBindsAttemptAndCause(t *testing.T) {
	a, b := fixture(t, true, true)
	for _, pair := range [][2]string{
		{"prepare", "launch"}, {canary, "different payload"}, {digest, checkpoint + operation},
		{`"operation_id":"` + operation, `"operation_id":"` + boot},
		{`"checkpoint_id":"` + checkpoint, `"checkpoint_id":"` + machine},
	} {
		changed := b
		changed.Message = strings.Replace(changed.Message, pair[0], pair[1], 1)
		check(t, line(t, a)+line(t, changed), 1, counts{Helper: 1, Node: 1, HelperOnly: 1, NodeOnly: 1})
	}
}

func TestRejectInvalidAndStaleRows(t *testing.T) {
	a, b := fixture(t, false, true)
	h, n := line(t, a), line(t, b)
	for _, mutate := range []func(*row){
		func(x *row) { x.Machine = checkpoint }, func(x *row) { x.Boot = operation }, func(x *row) { x.Unit = helper },
		func(x *row) { x.Timestamp = "1767225599999999" }, func(x *row) { x.Timestamp = "1767225660000000" },
		func(x *row) { x.Timestamp = "1e16" }, func(x *row) { x.Cursor = "" }, func(x *row) { x.Monotonic = "0" },
		func(x *row) { x.Message = strings.Replace(x.Message, "network_probe", "bad_stage", 1) },
		func(x *row) { x.Message = strings.Replace(x.Message, "node-agent", "helper", 1) },
		func(x *row) { x.Message = strings.Replace(x.Message, "{", `{"cause":"helper",`, 1) },
		func(x *row) { x.Message = strings.Replace(x.Message, digest, "bad", 1) },
		func(x *row) { x.Message = canary },
	} {
		changed := b
		mutate(&changed)
		check(t, h+line(t, changed), 2, counts{})
	}
	for _, input := range []string{"", h + n + "{", h + n + "\n", h + strings.TrimSpace(n), h + n + strings.Repeat("x", maxLine) + "\n", h + strings.Replace(n, "{", `{"MESSAGE":"extra",`, 1)} {
		check(t, input, 2, counts{})
	}
}

func TestStreamBounds(t *testing.T) {
	a, _ := fixture(t, false, true)
	var data bytes.Buffer
	for i := range maxRows {
		a.Cursor = fmt.Sprintf("i=%d", i)
		data.WriteString(line(t, a))
	}
	check(t, data.String(), 1, counts{Helper: maxRows, HelperOnly: maxRows})
	a.Cursor = "extra"
	check(t, data.String()+line(t, a), 2, counts{})
	data.Reset()
	for i := 0; data.Len() <= maxBytes; i++ {
		a.Cursor = fmt.Sprintf("i=%d", i)
		data.WriteString(strings.Repeat(" ", 8192) + line(t, a))
	}
	check(t, data.String(), 2, counts{})
}

func TestExplicitWindow(t *testing.T) {
	a, b := fixture(t, false, true)
	for _, flags := range [][]string{nil, args[2:], args[:6], append([]string{}, args...)} {
		if len(flags) == len(args) {
			flags[7] = "2026-01-01T00:01:01Z"
		}
		var out bytes.Buffer
		if run(flags, strings.NewReader(line(t, a)+line(t, b)), &out, now) != 2 || out.Len() != 0 {
			t.Fatal("accepted missing or future bound")
		}
	}
}

func TestNoRawErrorOutput(t *testing.T) {
	if os.Getenv("SHAPEBOX_SYNTHETIC_JOURNAL_CHILD") == "1" {
		os.Args = append([]string{"fixture"}, args...)
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNoRawErrorOutput$")
	cmd.Env = append(os.Environ(), "SHAPEBOX_SYNTHETIC_JOURNAL_CHILD=1")
	cmd.Stdin = strings.NewReader(canary + "\n")
	output, err := cmd.CombinedOutput()
	if err == nil || cmd.ProcessState.ExitCode() != 2 || string(output) != "invalid checkpoint journal input, window or output\n" {
		t.Fatal("unexpected refusal output")
	}
}
