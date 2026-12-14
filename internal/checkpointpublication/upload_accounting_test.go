package checkpointpublication

import (
	"math"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func uploadFixture() (UploadBudget, UploadUsage, Evidence, string) {
	e, _ := publicationFixture()
	// 128 MiB memory plus three tiny files rounds once to 129 MiB.
	return UploadBudget{e.Local.Source.ProjectID, e.Local.Source.NodeID, 140, 3, 200, 300},
		UploadUsage{11, 2, 0, 160, 260}, e, strings.Repeat("c", 32)
}

func TestUploadAccountingLifecycle(t *testing.T) {
	b, u, e, op := uploadFixture()
	for _, outcome := range []string{"completed", "upload_failed", "consumed"} {
		t.Run(outcome, func(t *testing.T) {
			a, err := (UploadAccount{}).Reserve(b, u, e, op)
			if err != nil {
				t.Fatal(err)
			}
			charged := UploadUsage{140, 3, 1, 200, 300}
			check := func(want UploadUsage) {
				t.Helper()
				if a.Usage() != want {
					t.Fatalf("usage %+v, want %+v", a.Usage(), want)
				}
				retry, err := a.Reserve(b, a.Usage(), e, op)
				if err != nil || retry != a {
					t.Fatal("duplicate reservation", err)
				}
			}
			event := func(kind string) UploadEvent {
				ev := UploadEvent{Hold: a.hold, Kind: kind}
				if kind == "completed" {
					ev.DurableManifestSHA256 = classFixtureHash("DCM")
				}
				return ev
			}
			apply := func(kind string) {
				t.Helper()
				next, err := a.Apply(event(kind))
				if err != nil {
					t.Fatal(kind, err)
				}
				replay, err := next.Apply(event(kind))
				if err != nil || replay != next {
					t.Fatal("non-idempotent event", kind, err)
				}
				a = next
			}
			refuse := func(ev UploadEvent) {
				t.Helper()
				if got, err := a.Apply(ev); err == nil || got != a {
					t.Fatalf("unsafe transition %+v", ev)
				}
			}
			check(charged)
			apply("retry")
			check(charged)
			refuse(event("hold_released"))
			refuse(event("collected"))
			refuse(event("unknown"))
			other := event("completed")
			other.Hold.CheckpointID = strings.Repeat("2", 32)
			refuse(other)
			if got, err := a.Reserve(b, u, e, strings.Repeat("d", 32)); err == nil || got != a {
				t.Fatal("another operation reused charge")
			}
			changed := e
			changed.SuspendResultSHA256 = classFixtureHash("changed")
			if got, err := a.Reserve(b, u, changed, op); err == nil || got != a {
				t.Fatal("changed input reused charge")
			}
			apply(outcome)
			check(charged)
			refuse(event("retry"))
			refuse(event("collected"))
			if outcome == "completed" {
				refuse(event("upload_failed"))
				other = event("completed")
				other.DurableManifestSHA256 = classFixtureHash("different DCM")
				refuse(other)
			} else {
				refuse(event("completed"))
			}
			apply("hold_released")
			debt := u
			debt.RemoteMiB = 140
			check(debt)
			if outcome == "completed" {
				refuse(event("collected"))
				apply("consumed")
				check(debt)
			}
			apply("collected")
			check(u)
			apply("hold_released")
			apply(outcome)
			check(u)
		})
	}
}

func TestUploadAccountingLimits(t *testing.T) {
	for name, change := range map[string]func(*UploadBudget, *UploadUsage, *Evidence){
		"quota":            func(b *UploadBudget, u *UploadUsage, e *Evidence) { b.RemoteMiB-- },
		"pending":          func(b *UploadBudget, u *UploadUsage, e *Evidence) { b.PendingLimit-- },
		"busy":             func(b *UploadBudget, u *UploadUsage, e *Evidence) { u.NodePending = 1 },
		"project staging":  func(b *UploadBudget, u *UploadUsage, e *Evidence) { u.ProjectDiskMiB++ },
		"node staging":     func(b *UploadBudget, u *UploadUsage, e *Evidence) { u.NodeDiskMiB++ },
		"quota bound":      func(b *UploadBudget, u *UploadUsage, e *Evidence) { b.RemoteMiB = 1<<40 + 1 },
		"pending bound":    func(b *UploadBudget, u *UploadUsage, e *Evidence) { b.PendingLimit = 65 },
		"negative":         func(b *UploadBudget, u *UploadUsage, e *Evidence) { u.RemoteMiB = math.MinInt64 },
		"remote overflow":  func(b *UploadBudget, u *UploadUsage, e *Evidence) { u.RemoteMiB = math.MaxInt64 },
		"node overflow":    func(b *UploadBudget, u *UploadUsage, e *Evidence) { u.NodeDiskMiB = math.MaxInt64 },
		"project overflow": func(b *UploadBudget, u *UploadUsage, e *Evidence) { u.ProjectDiskMiB = math.MaxInt64 },
		"size overflow":    func(b *UploadBudget, u *UploadUsage, e *Evidence) { e.Local.Artifacts.Root.Bytes = math.MaxInt64 },
		"overlarge state": func(b *UploadBudget, u *UploadUsage, e *Evidence) {
			e.Local.Artifacts.State.Bytes = checkpoint.MaxStateBytes + 1
		},
		"wrong project": func(b *UploadBudget, u *UploadUsage, e *Evidence) { b.ProjectID = strings.Repeat("2", 32) },
		"wrong node":    func(b *UploadBudget, u *UploadUsage, e *Evidence) { b.NodeID = "other" },
		"pin mismatch":  func(b *UploadBudget, u *UploadUsage, e *Evidence) { e.Local.Artifacts.Root.Bytes++ },
	} {
		b, u, e, op := uploadFixture()
		change(&b, &u, &e)
		if a, err := (UploadAccount{}).Reserve(b, u, e, op); err == nil || a != (UploadAccount{}) {
			t.Error(name)
		}
	}
}

func TestUploadAccountingMaxRow(t *testing.T) {
	b, u, e, op := uploadFixture()
	b.RemoteMiB = 1 << 40
	b.ProjectDiskMiB = 1 << 40
	b.NodeDiskMiB = 1 << 40
	u.RemoteMiB = b.RemoteMiB - (1 << 20)
	e.Local.Resources.MemoryMiB = 65536
	e.Local.Resources.DiskMiB = 1 << 20
	e.Local.Source.RuntimeProfileSHA256 = e.Local.Resources.SHA256()
	p := &e.Local.Artifacts
	p.Memory.Bytes = 65536 << 20
	p.State.Bytes = checkpoint.MaxStateBytes
	p.Root.Bytes = (1 << 40) - p.Memory.Bytes - p.State.Bytes - p.Data.Bytes
	e.LocalManifestSHA256 = e.Local.SHA256()
	a, err := (UploadAccount{}).Reserve(b, u, e, op)
	if err != nil || a.Usage().RemoteMiB != b.RemoteMiB {
		t.Fatal("exact row maximum", err)
	}
	u.RemoteMiB = 0
	for _, size := range []int64{p.Root.Bytes + 1, (1 << 40) - p.Data.Bytes} {
		p.Root.Bytes = size
		e.LocalManifestSHA256 = e.Local.SHA256()
		if e.LocalManifestSHA256 == "" {
			t.Fatal("invalid large local fixture")
		}
		if _, err := (UploadAccount{}).Reserve(b, u, e, op); err != ErrUploadCapacity {
			t.Fatal("row overflow", err)
		}
	}
}
