package guestexecjob

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexec"
)

func testCommand() Command {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	return Command{Kind: Kind, Version: Version, JobID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("7", 64), MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/sh", "-c", "sleep 40"}, Env: []string{"B=2", "A=1"}, Cwd: "/", MaxRuntimeMS: 45000, TailBytes: 64, IssuedAt: now, ExpiresAt: now.Add(CommandLifetime)}
}

func TestCommandValidationAndCanonicalHash(t *testing.T) {
	c := testCommand()
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	h1, _ := c.SHA256()
	c.Env = []string{"A=1", "B=2"}
	c.IssuedAt = c.IssuedAt.In(time.FixedZone("x", 3600))
	h2, _ := c.SHA256()
	if h1 != h2 {
		t.Fatal("environment order or zone changed the hash")
	}
	// The job command is domain separated from the bounded exec command.
	raw, _ := c.Canonical()
	var bounded guestexec.Command
	if json.Unmarshal(raw, &bounded) == nil && bounded.Validate() == nil {
		t.Fatal("job command parsed as bounded exec command")
	}
	for name, mutate := range map[string]func(*Command){
		"kind":          func(c *Command) { c.Kind = "guest_exec" },
		"version":       func(c *Command) { c.Version = 2 },
		"job":           func(c *Command) { c.JobID = "x" },
		"relative argv": func(c *Command) { c.Argv = []string{"sh"} },
		"relative cwd":  func(c *Command) { c.Cwd = "tmp" },
		"runtime low":   func(c *Command) { c.MaxRuntimeMS = 999 },
		"runtime high":  func(c *Command) { c.MaxRuntimeMS = MaxRuntimeCeiling.Milliseconds() + 1 },
		"tail zero":     func(c *Command) { c.TailBytes = 0 },
		"tail high":     func(c *Command) { c.TailBytes = MaxTailBytes + 1 },
		"dup env":       func(c *Command) { c.Env = []string{"A=1", "A=2"} },
		"bad env":       func(c *Command) { c.Env = []string{"1A=1"} },
		"nul argv":      func(c *Command) { c.Argv = []string{"/bin/x", "a\x00"} },
		"lifetime":      func(c *Command) { c.ExpiresAt = c.IssuedAt.Add(CommandLifetime + time.Second) },
		"oversize": func(c *Command) {
			c.Argv = []string{"/bin/x", strings.Repeat("a", 4096), strings.Repeat("a", 4096), strings.Repeat("a", 4096), strings.Repeat("a", 4096), strings.Repeat("a", 4096), strings.Repeat("a", 4096), strings.Repeat("a", 4096), strings.Repeat("a", 4096)}
		},
	} {
		bad := testCommand()
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("accepted", name)
		}
	}
	if c.ValidateAt(c.ExpiresAt) == nil || c.ValidateAt(c.IssuedAt) != nil {
		t.Fatal("start freshness")
	}
}

func TestInputHonorsConfiguredMaximum(t *testing.T) {
	in := testCommand().Input()
	if e := in.Validate(time.Minute); e != nil {
		t.Fatal("45s job refused under a one-minute maximum", e)
	}
	in.MaxRuntimeMS = 61000
	if in.Validate(time.Minute) == nil {
		t.Fatal("runtime above configured maximum accepted")
	}
	if in.Validate(MaxRuntimeCeiling) != nil {
		t.Fatal("runtime within ceiling refused")
	}
	for _, limit := range []time.Duration{0, 59 * time.Second, MaxRuntimeCeiling + time.Second} {
		if in.Validate(limit) == nil {
			t.Fatal("configured maximum outside bounds accepted", limit)
		}
	}
	// The bounded exec stays capped at 30 s; a job is the only longer path.
	bounded := guestexec.Command{Version: 1, ExecID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "n", NodeGenerationSHA256: strings.Repeat("7", 64), MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/true"}, Env: []string{}, Cwd: "/", TimeoutMS: 45000, MaxOutputBytes: 1, IssuedAt: time.Unix(1, 0), ExpiresAt: time.Unix(2, 0)}
	if bounded.Validate() == nil {
		t.Fatal("bounded exec accepted a 45 s timeout")
	}
}

func TestObservationInvariants(t *testing.T) {
	c := testCommand()
	hash, _ := c.SHA256()
	epoch := strings.Repeat("e", 32)
	zero, code := 0, 7
	base := Observation{Version: Version, JobID: c.JobID, CommandSHA256: hash, State: StateRunning, AgentEpoch: epoch, ObservedAt: time.Now(), ElapsedMS: 31000, Stdout: []byte("tail"), StdoutBytes: 4}
	if e := base.ValidateFor(c); e != nil {
		t.Fatal(e)
	}
	ok := []func(*Observation){
		func(o *Observation) { o.State = StateExited; o.ExitCode = &code },
		func(o *Observation) {
			o.Stdout = []byte(strings.Repeat("x", 64))
			o.StdoutBytes = 100000
			o.Truncated = true
		},
		func(o *Observation) { o.State = StateCanceled; o.ExitCode = nil },
		func(o *Observation) { o.State = StateTimedOut; m := -1; o.ExitCode = &m },
	}
	for i, f := range ok {
		o := base
		f(&o)
		if e := o.ValidateFor(c); e != nil {
			t.Fatal("valid observation refused", i, e)
		}
	}
	bad := map[string]func(*Observation){
		"hash": func(o *Observation) { o.CommandSHA256 = strings.Repeat("0", 64) },
		"tail over": func(o *Observation) {
			o.Stdout = []byte(strings.Repeat("x", 65))
			o.StdoutBytes = 65
			o.Truncated = true
		},
		"truncation lie":   func(o *Observation) { o.StdoutBytes = 100 },
		"truncation claim": func(o *Observation) { o.Truncated = true },
		"running exit":     func(o *Observation) { o.ExitCode = &zero },
		"exited no code":   func(o *Observation) { o.State = StateExited },
		"negative elapsed": func(o *Observation) { o.ElapsedMS = -1 },
		"no epoch":         func(o *Observation) { o.AgentEpoch = "" },
		"state":            func(o *Observation) { o.State = "pending" },
		"error on running": func(o *Observation) { o.ErrorCode = ErrorJobNotFound },
		"start failed out": func(o *Observation) { o.State = StateStartFailed },
	}
	for name, f := range bad {
		o := base
		f(&o)
		if o.ValidateFor(c) == nil {
			t.Fatal("invalid observation accepted", name)
		}
	}
	r, e := Refusal(c, StateRejected, ErrorUnsupportedByGuest, time.Now())
	if e != nil || !Terminal(r.State) {
		t.Fatal(e)
	}
	if _, e = Refusal(c, StateRejected, ErrorJobNotFound, time.Now()); e == nil {
		t.Fatal("error code accepted for wrong state")
	}
	if _, e = Refusal(c, StateLost, ErrorGuestAgentRestarted, time.Now()); e != nil {
		t.Fatal(e)
	}
	if Terminal(StateRunning) || Terminal(StatePending) {
		t.Fatal("non-terminal state reported terminal")
	}
}
