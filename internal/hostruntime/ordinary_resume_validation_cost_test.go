package hostruntime

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// Each ordinary resume layer (recovery -> disposal -> cleanup) embeds the
// previous layer's accepted result. Validating a layer must check its embedded
// command a bounded number of times; re-validating it once per derived digest
// compounds per layer and made one cleanup result check cost thousands of
// resume-command validations.
//
// Allocation counts are deterministic, so the ratio against a single resume
// command digest is a stable, timing-independent bound on validation work.
func TestOrdinaryResumeValidationCostIsLinearInNesting(t *testing.T) {
	_, e, r := ordinaryCleanupFixture()
	if !e.AcceptsResult(r) || r.SHA256() == "" {
		t.Fatal("invalid cleanup fixture")
	}
	resume := r.Command.Disposal.Command.Recovery.Command.Resume
	unit := testing.AllocsPerRun(5, func() { _ = resume.SHA256() })
	if unit == 0 {
		t.Fatal("resume digest unexpectedly allocation-free")
	}
	for name, check := range map[string]func(){
		"recovery result": func() { _ = r.Command.Disposal.Command.Recovery.SHA256() },
		"disposal result": func() { _ = r.Command.Disposal.SHA256() },
		"cleanup command": func() { _ = r.Command.SHA256() },
		"cleanup result":  func() { _ = r.SHA256() },
		"cleanup accepts": func() { _ = e.AcceptsResult(r) },
		"cleanup progress": func() {
			_ = OrdinaryResumeCleanupProgress{Version: 1, CommandSHA256: r.Command.SHA256()}.ValidFor(r.Command)
		},
	} {
		ratio := testing.AllocsPerRun(2, check) / unit
		t.Logf("%s: %.1f resume-digest units", name, ratio)
		if ratio > 64 {
			t.Errorf("%s costs %.0f resume-digest units; nested validation is compounding", name, ratio)
		}
	}
}

func BenchmarkOrdinaryResumeCleanupResultSHA256(b *testing.B) {
	_, _, r := ordinaryCleanupFixture()
	for b.Loop() {
		if r.SHA256() == "" {
			b.Fatal("invalid")
		}
	}
}

func BenchmarkOrdinaryResumeCleanupMaximumCommandValid(b *testing.B) {
	c, _, _ := ordinaryCleanupFixture()
	for i := 1; i < 1024; i++ {
		c.Checkpoints = append(c.Checkpoints, CheckpointPin{fmt.Sprintf("%032x", i), strings.Repeat("a", 64)})
	}
	sort.Slice(c.Checkpoints, func(i, j int) bool { return c.Checkpoints[i].CheckpointID < c.Checkpoints[j].CheckpointID })
	for b.Loop() {
		if !c.Valid() {
			b.Fatal("invalid")
		}
	}
}
