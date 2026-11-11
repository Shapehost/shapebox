package guestexec

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func commandFixture() Command {
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	return Command{Version: 1, ExecID: strings.Repeat("a", 32), ProjectID: strings.Repeat("b", 32), MachineID: strings.Repeat("c", 32), AssignmentID: strings.Repeat("d", 32), StartOperationID: strings.Repeat("e", 32), StartCommandSHA256: strings.Repeat("f", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("a", 64), MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/echo", "hello"}, Env: []string{"B=2", "A=1"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024, IssuedAt: now, ExpiresAt: now.Add(CommandLifetime)}
}
func TestCanonicalNormalizesEnvironmentAndTimeWithoutMutation(t *testing.T) {
	a := commandFixture()
	b := a
	b.Env = []string{"A=1", "B=2"}
	b.IssuedAt = b.IssuedAt.In(time.FixedZone("offset", 3600))
	b.ExpiresAt = b.ExpiresAt.In(time.FixedZone("offset", 3600))
	one, e := a.Canonical()
	if e != nil {
		t.Fatal(e)
	}
	two, e := b.Canonical()
	if e != nil || !bytes.Equal(one, two) || a.Env[0] != "B=2" {
		t.Fatal("noncanonical or mutated", e)
	}
	a.Env = nil
	b = a
	b.Env = []string{}
	one, _ = a.Canonical()
	two, _ = b.Canonical()
	if !bytes.Equal(one, two) {
		t.Fatal("nil environment differs")
	}
}
func TestEveryCommandFieldBoundByHash(t *testing.T) {
	base := commandFixture()
	raw, _ := base.Canonical()
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	original, _ := base.SHA256()
	for key := range fields {
		t.Run(key, func(t *testing.T) {
			copyFields := map[string]json.RawMessage{}
			for k, v := range fields {
				copyFields[k] = v
			}
			// Dropping any required identity/execution field either changes the digest or
			// is rejected. Env is replaced since its empty form is intentionally valid.
			delete(copyFields, key)
			data, _ := json.Marshal(copyFields)
			var changed Command
			json.Unmarshal(data, &changed)
			hash, e := changed.SHA256()
			if e == nil && hash == original {
				t.Fatal("field not bound")
			}
		})
	}
}
func TestInvalidCommandsAndFrameBounds(t *testing.T) {
	cases := map[string]func(*Command){
		"duplicate-env":       func(c *Command) { c.Env = []string{"A=1", "A=2"} },
		"invalid-env":         func(c *Command) { c.Env = []string{"A-B=1"} },
		"nul":                 func(c *Command) { c.Argv[1] = "x\x00y" },
		"utf8":                func(c *Command) { c.Argv[1] = string([]byte{255}) },
		"relative-executable": func(c *Command) { c.Argv[0] = "echo" },
		"relative-cwd":        func(c *Command) { c.Cwd = "tmp" },
		"argc":                func(c *Command) { c.Argv = make([]string, 65); c.Argv[0] = "/bin/echo" },
		"large-frame": func(c *Command) {
			c.Argv = []string{"/bin/echo"}
			for i := 0; i < 10; i++ {
				c.Argv = append(c.Argv, strings.Repeat("x", 4000))
			}
		},
		"json-expansion": func(c *Command) {
			c.Argv = []string{"/bin/echo"}
			for i := 0; i < 3; i++ {
				c.Argv = append(c.Argv, strings.Repeat("\n", 4000))
			}
			c.Env = []string{"A=" + strings.Repeat("\n", 4000), "B=" + strings.Repeat("\n", 4000)}
		},
		"timeout": func(c *Command) { c.TimeoutMS = 30001 }, "output": func(c *Command) { c.MaxOutputBytes = 16385 },
		"lifetime": func(c *Command) { c.ExpiresAt = c.IssuedAt.Add(CommandLifetime + time.Nanosecond) },
		"epoch":    func(c *Command) { c.AssignmentEpoch = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := commandFixture()
			mutate(&c)
			if c.Validate() == nil {
				t.Fatal("invalid command accepted")
			}
		})
	}
	c := commandFixture()
	if c.ValidateAt(c.IssuedAt) != nil || c.ValidateAt(c.ExpiresAt) == nil || c.Validate() != nil {
		t.Fatal("expiry confused historical validation")
	}
}
func TestPrivateResultBindingAndNoOutputForUncertainOutcome(t *testing.T) {
	c := commandFixture()
	hash, _ := c.SHA256()
	exit := 7
	result := Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", ExitCode: &exit, Stdout: []byte{0, 255, 1}, StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second)}
	if result.ValidateFor(c) != nil {
		t.Fatal("nonzero exit/binary output rejected")
	}
	for _, status := range []string{"unknown", "rejected"} {
		r := result
		r.Status = status
		r.ErrorCode = "transport_lost"
		if r.ValidateFor(c) == nil {
			t.Fatal("uncertain outcome disclosed output")
		}
		r.ExitCode = nil
		r.Stdout = nil
		if r.ValidateFor(c) != nil {
			t.Fatal("valid uncertainty rejected")
		}
		r.ErrorCode = "private arbitrary diagnostic"
		if r.ValidateFor(c) == nil {
			t.Fatal("unbounded diagnostic accepted")
		}
	}
	result.Stdout = make([]byte, c.MaxOutputBytes)
	result.Stderr = []byte{1}
	if result.ValidateFor(c) == nil {
		t.Fatal("combined output bound not enforced")
	}
	result.Stdout = nil
	result.Stderr = nil
	result.CommandSHA256 = strings.Repeat("0", 64)
	if result.ValidateFor(c) == nil {
		t.Fatal("wrong command result accepted")
	}
}
