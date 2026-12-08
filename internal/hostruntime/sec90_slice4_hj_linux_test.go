//go:build linux

package hostruntime

// SEC-90 slice 4: the guest exec retirement (RetireExec) as a durable
// sequence of the M5-05 journal fault matrices ("exec-retirement" in
// hjSequences). It retires two completed execs past their retention: the
// inventory expires their results, the pending retirement state is made
// durable, the records are removed, and the receipt state replaces the
// pending one. The builder uses only functions the base already had, so
// the same sequence runs on the base (path form) and on the slice
// (descriptor form) and their counts compare.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestexec"
)

func hjExecRetirement(t *testing.T) *hjFixture {
	t.Helper()
	m, _, base, s := execFixture(t)
	ws := m.p.Workspace
	dir, err := execDirectory(ws)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	issued := now.Add(-time.Hour).Truncate(time.Second)
	var entries []guestexec.RetirementEntry
	var ids []string
	for n := range 2 {
		c := base
		c.ExecID, c.IssuedAt, c.ExpiresAt, c.RequestWindowUnix = sec90ID(7000000+n), issued, issued.Add(5*time.Minute), issued.Unix()
		hash, err := c.SHA256()
		if err != nil {
			t.Fatal(err)
		}
		in := guestExecIntent{Version: 2, ExecID: c.ExecID, CommandSHA256: hash, StartOperationID: c.StartOperationID, StartedAt: issued, RetainUntil: c.ExpiresAt.Add(guestexec.ResultLifetime), RequestWindowUnix: c.RequestWindowUnix}
		zero := 0
		r := guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", RetirementVersion: 1, ExitCode: &zero, StartedAt: issued, CompletedAt: issued.Add(time.Second)}
		if err = writeExclusive(dir, c.ExecID+".intent.json", in); err == nil {
			err = writeExclusive(dir, c.ExecID+".result.json", r)
		}
		if err == nil {
			err = preserveExecTerminal(dir, in)
		}
		if err != nil {
			t.Fatal(err)
		}
		rh, _ := guestexec.ResultSHA256(r)
		entries = append(entries, guestexec.RetirementEntry{ExecID: c.ExecID, CommandSHA256: hash, StartOperationID: c.StartOperationID, RequestWindowUnix: c.RequestWindowUnix, ExpiresAt: c.ExpiresAt, ResultSHA256: rh, Status: "completed"})
		ids = append(ids, c.ExecID)
	}
	command := guestexec.RetirementCommand{Version: 1, RetirementID: sec90ID(7100000), OwnerOperationID: base.StartOperationID, NodeID: base.NodeID, NodeGenerationSHA256: base.NodeGenerationSHA256, Sequence: 1, RejectThroughUnix: now.Add(-30 * time.Minute).Unix(), Entries: entries}
	hash, err := command.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	digest := func(r guestexec.RetirementReceipt) string { raw, _ := json.Marshal(r); return string(raw) }
	return &hjFixture{
		roots: []string{ws},
		attempt: func(bool) (string, error) {
			g, err := s.SignExecRetirement(hash, command.NodeID, command.NodeGenerationSHA256, command.OwnerOperationID, command.RetirementID, time.Now().UTC())
			if err != nil {
				return "", err
			}
			r, err := m.RetireExec(context.Background(), command, g, s.PublicKey())
			return digest(r), err
		},
		lookup: func() (string, bool, error) {
			state, err := readExecRetirement(ws)
			if err != nil || state == nil || state.Receipt == nil {
				return "", false, err
			}
			return digest(*state.Receipt), true, nil
		},
		refused: hjRefusedRecovery,
		// A retired exec's terminal or intent may be gone only once the
		// retirement state that proves the batch was validated is durable.
		state: func(list func(string) []string) string {
			present := map[string]bool{}
			for _, name := range list(dir) {
				present[name] = true
			}
			for _, id := range ids {
				if present[id+".terminal.json"] && present[id+".intent.json"] {
					continue
				}
				for _, name := range list(filepath.Join(ws, execRetirementFamily)) {
					if name == "state.json" {
						return ""
					}
				}
				return "exec " + id + " retired without a durable retirement state"
			}
			return ""
		},
	}
}
