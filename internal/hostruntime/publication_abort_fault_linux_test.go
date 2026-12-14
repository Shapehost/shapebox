//go:build linux

package hostruntime

import (
	"strings"
	"testing"
)

// Abort acknowledges the durable receipt before releaseIdleAt reads usage.
// A failed read during that final check may keep the lock, but a failed
// receipt write must never return success on the first attempt.
func TestPublicationAbortToleratesOnlyIdleRechecks(t *testing.T) {
	seq := hjSequence{"publication-abort", func(t *testing.T) *hjFixture {
		fx, _ := hjPublicationAbort(t)
		return fx
	}}
	base := runHJ(t, seq, nil)
	hjReport(t, "base", base)
	owner := strings.Repeat("a", 32)
	suffix := []struct{ kind, label string }{
		{"fsync", "read:" + owner + ".json"},
		{"dirfsync", "dir:fleet"},
		{"fsync", "read:" + owner + ".closing.json"},
		{"fsync", "read:" + owner + ".receipt.json"},
		{"dirfsync", "dir:publication-import-aborts"},
	}
	start := len(base.ops) - len(suffix)
	if start < 1 || base.ops[start-1].Kind != "dirfsync" || base.ops[start-1].Label != "dir:publication-import-aborts" {
		t.Fatal("expected receipt directory sync before final accounting")
	}
	for i, want := range suffix {
		if got := base.ops[start+i]; got.Kind != want.kind || got.Label != want.label {
			t.Fatalf("unexpected accounting operation %d: %s %s", i, got.Kind, got.Label)
		}
	}
	for _, fault := range hjFaults(base.ops) {
		out := runHJ(t, seq, &fault)
		hjReport(t, fault.name, out)
		if out.missed || out.tolerated != (fault.index >= start) {
			t.Errorf("%s: missed=%t tolerated=%t", fault.name, out.missed, out.tolerated)
		}
	}
}
