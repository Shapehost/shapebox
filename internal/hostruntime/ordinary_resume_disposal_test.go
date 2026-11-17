package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func ordinaryDisposalFixture() (OrdinaryResumeDisposalCommand, OrdinaryResumeDisposalExecution, OrdinaryResumeDisposalResult) {
	_, _, recovery := ordinaryRecoveryFixture()
	c := OrdinaryResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Recovery: recovery, HelperSHA256: strings.Repeat("e", 64), IssuedAt: recovery.CompletedAt.Add(time.Second)}
	q := OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	executor := recovery.Preparation.Executor
	executor.HelperSHA256 = c.HelperSHA256
	executor.ObservedAt = c.IssuedAt
	p := OrdinaryResumeDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("f", 32), InventorySHA256: strings.Repeat("a", 64), QuarantineSHA256: strings.Repeat("b", 64), Executor: executor, RootBytes: c.Recovery.Command.Prepared.RootSize, DataBytes: c.Recovery.Command.Prepared.DataSize, PreparedAt: c.IssuedAt, ExpiresAt: q.ExpiresAt}
	e := OrdinaryResumeDisposalExecution{Command: c, Preparation: p}
	r := OrdinaryResumeDisposalResult{Version: 1, Command: c, Preparation: p, ExecutionSHA256: e.SHA256(), TerminalFenceSHA256: recovery.FenceSHA256, QuarantineSHA256: p.QuarantineSHA256, ObjectsRemoved: true, SourcePayloadPreserved: true, CheckpointPayloadPreserved: true, RemovedRootBytes: p.RootBytes, RemovedDataBytes: p.DataBytes, ReleasedCopyDiskMiB: c.CopyBudgetMiB(), CompletedAt: p.PreparedAt.Add(time.Second)}
	return c, e, r
}
func TestOrdinaryResumeDisposalContracts(t *testing.T) {
	c, e, r := ordinaryDisposalFixture()
	if !c.Valid() || !e.Valid() || !r.ValidFor(c) || !e.AcceptsResult(r) {
		t.Fatal("invalid fixture")
	}
	for name, mutate := range map[string]func(*OrdinaryResumeDisposalResult){
		"other recovery": func(r *OrdinaryResumeDisposalResult) {
			r.Command.Recovery.ProcessInventorySHA256 = strings.Repeat("c", 64)
		},
		"source removed":     func(r *OrdinaryResumeDisposalResult) { r.SourcePayloadPreserved = false },
		"checkpoint removed": func(r *OrdinaryResumeDisposalResult) { r.CheckpointPayloadPreserved = false },
		"over-release":       func(r *OrdinaryResumeDisposalResult) { r.ReleasedCopyDiskMiB++ },
		"wrong bytes":        func(r *OrdinaryResumeDisposalResult) { r.RemovedDataBytes++ },
		"other quarantine":   func(r *OrdinaryResumeDisposalResult) { r.QuarantineSHA256 = strings.Repeat("c", 64) },
		"other fence":        func(r *OrdinaryResumeDisposalResult) { r.TerminalFenceSHA256 = strings.Repeat("c", 64) },
		"expired":            func(r *OrdinaryResumeDisposalResult) { r.CompletedAt = r.Preparation.ExpiresAt },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			mutate(&bad)
			if bad.ValidFor(c) || e.AcceptsResult(bad) {
				t.Fatal("unsafe disposal result accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*OrdinaryResumeDisposalPreparation){
		"original helper": func(p *OrdinaryResumeDisposalPreparation) { p.Executor.Process = c.Recovery.Command.Prepared.Helper },
		"original VMM":    func(p *OrdinaryResumeDisposalPreparation) { p.Executor.Process = c.Recovery.Command.Launched.Process },
		"wrong executor binary": func(p *OrdinaryResumeDisposalPreparation) {
			p.Executor.HelperSHA256 = c.Recovery.Command.RecoveryHelperSHA256
		},
		"before disposal authority": func(p *OrdinaryResumeDisposalPreparation) { p.Executor.ObservedAt = c.IssuedAt.Add(-time.Nanosecond) },
		"wrong root extent":         func(p *OrdinaryResumeDisposalPreparation) { p.RootBytes++ },
	} {
		t.Run(name, func(t *testing.T) {
			bad := e.Preparation
			mutate(&bad)
			if bad.ValidFor(c) {
				t.Fatal("unsafe preparation accepted")
			}
		})
	}
	same := c
	same.HelperSHA256 = c.Recovery.Command.RecoveryHelperSHA256
	if !same.Valid() {
		t.Fatal("same binary unnecessarily refused")
	}
	p := e.Preparation
	p.CommandSHA256 = same.SHA256()
	p.Executor.HelperSHA256 = same.HelperSHA256
	if !p.ValidFor(same) {
		t.Fatal("same binary distinct executor refused")
	}
	bad := c
	bad.IssuedAt = c.Recovery.CompletedAt.Add(-time.Nanosecond)
	if bad.Valid() {
		t.Fatal("disposal before terminal drain")
	}
}

func TestOrdinaryResumeDisposalRepairChangesSignedPreimage(t *testing.T) {
	c, e, r := ordinaryDisposalFixture()
	repair := OrdinaryResumeDisposalRepair{Generation: 1, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: e.SHA256()}
	q := OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	original := q.SHA256()
	q.Repair = repair
	if !q.Valid() || q.SHA256() == original {
		t.Fatal("repair generation omitted from signed preparation")
	}
	repaired := e
	repaired.Preparation.Repair = repair
	repaired.Preparation.RequestSHA256 = q.SHA256()
	if !repaired.Valid() || repaired.SHA256() == e.SHA256() || repaired.AcceptsResult(r) {
		t.Fatal("repair execution did not fence original result")
	}
	for _, bad := range []OrdinaryResumeDisposalRepair{{Generation: 1}, {Generation: 17, OperationID: repair.OperationID, PriorExecutionSHA256: repair.PriorExecutionSHA256}, {Generation: 1, OperationID: c.OperationID, PriorExecutionSHA256: repair.PriorExecutionSHA256}} {
		q.Repair = bad
		if q.Valid() {
			t.Fatal("invalid repair accepted")
		}
	}
}

func TestOrdinaryResumeDisposalProgressIsOnlyJournalIdentity(t *testing.T) {
	c, e, _ := ordinaryDisposalFixture()
	p := OrdinaryResumeDisposalProgress{Version: 1, CommandSHA256: c.SHA256()}
	if !p.ValidFor(c) {
		t.Fatal("empty protected journal identity rejected")
	}
	p.LastExecutionSHA256 = e.SHA256()
	if p.ValidFor(c) {
		t.Fatal("absent record carried fabricated execution")
	}
	p.ExecutionPresent = true
	if !p.ValidFor(c) {
		t.Fatal("initial execution identity rejected")
	}
	p.RepairGeneration = 17
	if p.ValidFor(c) {
		t.Fatal("unbounded repair generation")
	}
}
