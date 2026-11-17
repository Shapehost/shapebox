package hostruntime

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

func ordinaryCleanupFixture() (OrdinaryResumeCleanupCommand, OrdinaryResumeCleanupExecution, OrdinaryResumeCleanupResult) {
	_, _, d := ordinaryDisposalFixture()
	source := d.Command.Recovery.Command.Resume.Manifest.Source
	c := OrdinaryResumeCleanupCommand{Version: 1, OperationID: strings.Repeat("ab", 16), Disposal: d, HelperSHA256: strings.Repeat("e", 64), IssuedAt: d.CompletedAt.Add(time.Second), StartOperationID: source.DiskOwnerOperationID, StartCommandSHA256: source.StartCommandSHA256, DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: source.ProfileSHA256, Checkpoints: []CheckpointPin{{d.Command.Recovery.Command.Resume.Manifest.CheckpointID, d.Command.Recovery.Command.Resume.ManifestSHA256}}, ChainSHA256: strings.Repeat("c", 64)}
	q := OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	x := d.Preparation.Executor
	x.ObservedAt = c.IssuedAt
	x.HelperSHA256 = c.HelperSHA256
	p := OrdinaryResumeCleanupPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("ac", 16), PlanSHA256: strings.Repeat("b", 64), RemainingInventorySHA256: strings.Repeat("d", 64), Executor: x, Amounts: OrdinaryResumeCleanupAmounts{CheckpointCount: 1, CheckpointBytes: 4096, OriginalRootBytes: d.Command.Recovery.Command.Prepared.RootSize, OriginalDataBytes: d.Command.Recovery.Command.Prepared.DataSize}, PreparedAt: c.IssuedAt, ExpiresAt: q.ExpiresAt}
	e := OrdinaryResumeCleanupExecution{Command: c, Preparation: p}
	r := OrdinaryResumeCleanupResult{Version: 1, Command: c, Preparation: p, ExecutionSHA256: e.SHA256(), PlanSHA256: p.PlanSHA256, ChainSHA256: c.ChainSHA256, CheckpointArtifactsRemoved: true, SourceCopiesRemoved: true, OriginalOwnerRemoved: true, Removed: p.Amounts, CompletedAt: p.PreparedAt.Add(time.Second)}
	return c, e, r
}
func TestOrdinaryResumeCleanupContracts(t *testing.T) {
	c, e, r := ordinaryCleanupFixture()
	if !c.Valid() || !e.Valid() || !e.AcceptsResult(r) {
		t.Fatal("invalid cleanup fixture", c.Valid(), e.Valid(), r.ValidFor(c))
	}
	for name, change := range map[string]func(*OrdinaryResumeCleanupResult){
		"checkpoint retained": func(r *OrdinaryResumeCleanupResult) { r.CheckpointArtifactsRemoved = false },
		"source retained":     func(r *OrdinaryResumeCleanupResult) { r.SourceCopiesRemoved = false },
		"owner retained":      func(r *OrdinaryResumeCleanupResult) { r.OriginalOwnerRemoved = false },
		"other chain":         func(r *OrdinaryResumeCleanupResult) { r.ChainSHA256 = strings.Repeat("a", 64) },
		"other plan":          func(r *OrdinaryResumeCleanupResult) { r.PlanSHA256 = strings.Repeat("a", 64) },
		"other source extent": func(r *OrdinaryResumeCleanupResult) { r.Removed.SourceCopyBytes++ },
		"other owner extent":  func(r *OrdinaryResumeCleanupResult) { r.Removed.OriginalRootBytes++ },
		"expired":             func(r *OrdinaryResumeCleanupResult) { r.CompletedAt = r.Preparation.ExpiresAt },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			change(&bad)
			if bad.ValidFor(c) || e.AcceptsResult(bad) {
				t.Fatal("unsafe release proof accepted")
			}
		})
	}
	bad := c
	bad.StartOperationID = strings.Repeat("ad", 16)
	if bad.Valid() {
		t.Fatal("unsupported restart lineage accepted")
	}
	bad = c
	bad.OperationID = c.Disposal.Command.OperationID
	if bad.Valid() {
		t.Fatal("disposal identity reused")
	}
	repair := OrdinaryResumeCleanupRepair{Generation: 1, OperationID: strings.Repeat("ae", 16), PriorExecutionSHA256: e.SHA256()}
	next := e
	next.Preparation.Repair = repair
	if !next.Valid() || next.SHA256() == e.SHA256() || next.AcceptsResult(r) {
		t.Fatal("repair missing signed preimage")
	}
	next.Preparation.Repair.OperationID = c.StartOperationID
	if next.Valid() {
		t.Fatal("repair reused original identity")
	}
	next = e
	next.Preparation.Executor.Process = c.Disposal.Command.Recovery.Command.Launched.Process
	if next.Valid() {
		t.Fatal("original executor accepted")
	}
}
func TestOrdinaryResumeCleanupMaximumChainBound(t *testing.T) {
	c, _, _ := ordinaryCleanupFixture()
	for i := 1; i < 1024; i++ {
		c.Checkpoints = append(c.Checkpoints, CheckpointPin{fmt.Sprintf("%032x", i), strings.Repeat("a", 64)})
	}
	sort.Slice(c.Checkpoints, func(i, j int) bool { return c.Checkpoints[i].CheckpointID < c.Checkpoints[j].CheckpointID })
	if !c.Valid() {
		t.Fatal("maximum sorted pins refused")
	}
	raw, _ := json.Marshal(c)
	if len(raw) <= 64<<10 || len(raw) > OrdinaryResumeCleanupCommandMaxBytes {
		t.Fatal("wrong dedicated bound", len(raw))
	}
	c.Checkpoints = append(c.Checkpoints, CheckpointPin{strings.Repeat("f", 32), strings.Repeat("a", 64)})
	if c.Valid() {
		t.Fatal("unbounded pins")
	}
	if ordinaryCleanupBounded(strings.Repeat("a", OrdinaryResumeCleanupMaxBytes)) {
		t.Fatal("outer envelope exceeded bound")
	}
}
func TestOrdinaryResumeCleanupTypedChainHash(t *testing.T) {
	collect, result := checkpointCollectFixture()
	entry, err := OrdinaryResumeCleanupChainEntryFor(collect.Target, collect.Resume.Command, &collect.Resume, &result)
	if err != nil {
		t.Fatal(err)
	}
	original := OrdinaryResumeCleanupChainSHA256([]OrdinaryResumeCleanupChainEntry{entry})
	if original == "" {
		t.Fatal("empty chain")
	}
	noCollection, err := OrdinaryResumeCleanupChainEntryFor(collect.Target, collect.Resume.Command, &collect.Resume, nil)
	if err != nil || OrdinaryResumeCleanupChainSHA256([]OrdinaryResumeCleanupChainEntry{noCollection}) == original {
		t.Fatal("collection omitted from commitment", err)
	}
	bad := collect.Resume
	bad.Runtime.PID++
	if _, err = OrdinaryResumeCleanupChainEntryFor(collect.Target, collect.Resume.Command, &bad, &result); err == nil {
		t.Fatal("different accepted runtime")
	}
	populated := make([]OrdinaryResumeCleanupChainEntry, 1024)
	for i := range populated {
		populated[i] = entry
		populated[i].CheckpointID = fmt.Sprintf("%032x", i+1)
	}
	encoded, _ := json.Marshal(populated)
	if hash := OrdinaryResumeCleanupChainSHA256(populated); hash == "" || len(encoded) > OrdinaryResumeCleanupMaxBytes {
		t.Fatal("maximum populated chain exceeds dedicated hash envelope", len(encoded))
	}
	if OrdinaryResumeCleanupChainSHA256([]OrdinaryResumeCleanupChainEntry{entry, entry}) != "" {
		t.Fatal("duplicate checkpoint")
	}
}
