// Command checkpoint-journal-summary checks a preselected offline JSON-lines
// export. It never opens a journal or emits identifiers, messages or errors
// derived from input. Matching records are diagnostic, never recovery authority.
package main

import (
	"bufio"
	"encoding/json/v2"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

const (
	maxBytes   = 8 << 20
	maxLine    = 16 << 10
	maxRows    = 4096
	helper     = "shapebox-helper.service"
	node       = "shapebox-node.service"
	causeEvent = "checkpoint_resume_failure_cause"
)

type row struct {
	Machine   string `json:"_MACHINE_ID"`
	Boot      string `json:"_BOOT_ID"`
	Unit      string `json:"_SYSTEMD_UNIT"`
	Cursor    string `json:"__CURSOR"`
	Timestamp string `json:"__REALTIME_TIMESTAMP"`
	Monotonic string `json:"__MONOTONIC_TIMESTAMP"`
	Message   string `json:"MESSAGE"`
}

type event struct {
	hostruntime.FailureCause
	Checkpoint string `json:"checkpoint_id"`
	Operation  string `json:"operation_id"`
	Digest     string `json:"command_sha256"`
	Phase      string `json:"phase"`
	Kind       string `json:"attempt_kind"`
	Event      string `json:"event"`
	Cause      string `json:"cause"`
	Msg        string `json:"msg"`
	Component  string `json:"component"`
	Level      string `json:"level"`
	Time       string `json:"time"`
}

type counts struct {
	Helper      int `json:"helper_failures"`
	Node        int `json:"node_failures"`
	Matched     int `json:"matched_causes"`
	HelperOnly  int `json:"unmatched_helper"`
	NodeOnly    int `json:"unmatched_node_cause"`
	Unavailable int `json:"node_cause_unavailable"`
}

var (
	hexID   = regexp.MustCompile(`^[a-f0-9]{32}$`)
	decimal = regexp.MustCompile(`^(0|[1-9][0-9]{0,18})$`)
	cursor  = regexp.MustCompile(`^[!-~]{1,512}$`)
	prefix  = regexp.MustCompile(`^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} `)
	// The default slog handler writes a fixed attribute sequence in reportResumeFailure.
	defaultNode = regexp.MustCompile("^INFO " + causeEvent +
		` checkpoint_id=([a-f0-9]{32}) operation_id=([a-f0-9]{32}) command_sha256=([a-f0-9]{64})` +
		`(?: attempt_kind=(transition) phase=(prepare|launch))? cause=(helper|unavailable)` +
		`(?: stage=([a-z0-9_]+) class=([a-z0-9_]+)(?: probe=([a-z0-9_-]+))?` +
		`(?: errno=([1-9][0-9]{0,3}) errno_name=([A-Z0-9]+))?(?: message=("[a-z0-9 _:-]+"|[a-z0-9_:-]+))?)?$`)
)

func parseMessage(unit, message string) (machines.CheckpointResumeFailureReport, bool, bool) {
	var e event
	var r machines.CheckpointResumeFailureReport
	strict := json.RejectUnknownMembers(true)
	if p := prefix.FindString(message); p != "" {
		message = strings.TrimPrefix(message, p)
		if unit == node {
			m := defaultNode.FindStringSubmatch(message)
			if m == nil {
				return r, false, false
			}
			e.Checkpoint, e.Operation, e.Digest, e.Kind, e.Phase, e.Cause = m[1], m[2], m[3], m[4], m[5], m[6]
			e.Stage, e.Class, e.Probe, e.ErrnoName, e.Message = m[7], m[8], m[9], m[11], strings.Trim(m[12], `"`)
			e.Errno, _ = strconv.Atoi(m[10])
			e.Msg = causeEvent
		}
	} else {
		if json.Unmarshal([]byte(message), &e, strict) != nil || e.Level != "INFO" {
			return r, false, false
		}
		if unit == helper {
			if e.Component != "helper" {
				return r, false, false
			}
			message = e.Msg
			e = event{}
		} else if e.Component != "node-agent" {
			return r, false, false
		}
	}
	unavailable := false
	if unit == helper {
		if json.Unmarshal([]byte(message), &e, strict) != nil || e.Kind != "" || e.Cause != "" || e.Msg != "" {
			return r, false, false
		}
		switch e.Event {
		case "checkpoint_resume_failure":
		case "checkpoint_transition_resume_failure":
			e.Kind = machines.ResumeAttemptTransition
		default:
			return r, false, false
		}
	} else {
		if unit != node || e.Msg != causeEvent || e.Event != "" || e.Version != 0 {
			return r, false, false
		}
		switch e.Cause {
		case "helper":
		case "unavailable":
			if e.FailureCause != (hostruntime.FailureCause{}) {
				return r, false, false
			}
			unavailable = true
			// Check identifiers and phase through the same product validator, then
			// count this observation separately. It can never satisfy a helper match.
			e.Stage, e.Class = "unknown", "unknown"
		default:
			return r, false, false
		}
		e.Version = hostruntime.FailureCauseVersion
	}
	r = machines.CheckpointResumeFailureReport{Version: 1, CheckpointID: e.Checkpoint, OperationID: e.Operation, CommandSHA256: e.Digest, AttemptKind: e.Kind, Phase: e.Phase, Cause: e.FailureCause}
	return r, unavailable, r.Valid()
}

func number(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || !decimal.MatchString(s) {
		return -1
	}
	return n
}

func summarize(in io.Reader, machine, boot string, from, until int64) (counts, bool) {
	var c counts
	stream := &io.LimitedReader{R: in, N: maxBytes + 1}
	reader := bufio.NewReaderSize(stream, maxLine)
	seen := make(map[string]bool)
	pending := make(map[machines.CheckpointResumeFailureReport]int)
	var last int64
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		var item row
		if err != nil || stream.N == 0 || len(seen) >= maxRows || json.Unmarshal(line, &item) != nil ||
			item.Machine != machine || item.Boot != boot || !cursor.MatchString(item.Cursor) || seen[item.Cursor] {
			return counts{}, false
		}
		at, mono := number(item.Timestamp), number(item.Monotonic)
		if at < from || at >= until || mono < last {
			return counts{}, false
		}
		seen[item.Cursor] = true
		last = mono
		r, unavailable, valid := parseMessage(item.Unit, item.Message)
		if !valid {
			return counts{}, false
		}
		switch {
		case item.Unit == helper:
			c.Helper++
			pending[r]++
		case unavailable:
			c.Node++
			c.Unavailable++
		default:
			c.Node++
			if pending[r] > 0 {
				pending[r]--
				c.Matched++
			}
		}
	}
	c.HelperOnly = c.Helper - c.Matched
	c.NodeOnly = c.Node - c.Matched - c.Unavailable
	return c, len(seen) > 0
}

func run(args []string, in io.Reader, out io.Writer, now time.Time) int {
	f := flag.NewFlagSet("checkpoint-journal-summary", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	machine := f.String("machine-id", "", "")
	boot := f.String("boot-id", "", "")
	start := f.String("from", "", "")
	end := f.String("until", "", "")
	if f.Parse(args) != nil || f.NArg() != 0 || !hexID.MatchString(*machine) || !hexID.MatchString(*boot) {
		return 2
	}
	from, e1 := time.Parse(time.RFC3339, *start)
	until, e2 := time.Parse(time.RFC3339, *end)
	if e1 != nil || e2 != nil || from.UnixMicro() <= 0 || !from.Before(until) || until.After(now) ||
		from.Nanosecond()%1000 != 0 || until.Nanosecond()%1000 != 0 {
		return 2
	}
	c, ok := summarize(in, *machine, *boot, from.UnixMicro(), until.UnixMicro())
	if !ok {
		return 2
	}
	b, err := json.Marshal(c)
	if err != nil {
		return 2
	}
	if _, err := fmt.Fprintln(out, string(b)); err != nil {
		return 2
	}
	if c.Matched == 0 || c.HelperOnly+c.NodeOnly+c.Unavailable > 0 {
		return 1
	}
	return 0
}

func main() {
	code := run(os.Args[1:], os.Stdin, os.Stdout, time.Now())
	if code == 2 {
		fmt.Fprintln(os.Stderr, "invalid checkpoint journal input, window or output")
	}
	os.Exit(code)
}
