package checkpointpublication

import (
	"math"
	"testing"
)

func TestUploadReplayConsistency(t *testing.T) {
	b, u, e, op := uploadFixture()
	base, err := (UploadAccount{}).Reserve(b, u, e, op)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*UploadAccount){
		"missing charge":             func(a *UploadAccount) { a.remoteMiB = 0 },
		"negative charge":            func(a *UploadAccount) { a.remoteMiB = -1 },
		"short charge":               func(a *UploadAccount) { a.remoteMiB-- },
		"excess charge":              func(a *UploadAccount) { a.remoteMiB++ },
		"outcome without hold":       func(a *UploadAccount) { *a = UploadAccount{outcome: "upload_failed"} },
		"invalid outcome":            func(a *UploadAccount) { a.outcome = "unknown" },
		"local pin":                  func(a *UploadAccount) { a.outcome = a.hold.ManifestSHA256 },
		"premature release":          func(a *UploadAccount) { a.released = true },
		"pending consumption":        func(a *UploadAccount) { a.consumed = true },
		"collection before release":  func(a *UploadAccount) { a.outcome = "upload_failed"; a.collected = true },
		"collection of current copy": func(a *UploadAccount) { a.outcome = classFixtureHash("DCM"); a.released = true; a.collected = true },
	} {
		t.Run(name, func(t *testing.T) {
			a := base
			change(&a)
			if got, err := a.Reserve(b, u, e, op); err != ErrInvalid || got != a {
				t.Fatal("accepted inconsistent replay", err)
			}
		})
	}
	if got, err := base.Apply(UploadEvent{base.hold, "completed", base.hold.ManifestSHA256}); err != ErrInvalid || got != base {
		t.Error("accepted local manifest as durable pin")
	}
}

func TestUploadReleaseBacking(t *testing.T) {
	b, u, e, op := uploadFixture()
	base, err := (UploadAccount{}).Reserve(b, u, e, op)
	if err != nil {
		t.Fatal(err)
	}
	base.outcome = "upload_failed"
	for name, change := range map[string]func(*UploadUsage){
		"project pending": func(u *UploadUsage) { u.ProjectPending = 0 },
		"node pending":    func(u *UploadUsage) { u.NodePending = 0 },
		"project staging": func(u *UploadUsage) { u.ProjectDiskMiB = uploadStagingMiB - 1 },
		"node staging":    func(u *UploadUsage) { u.NodeDiskMiB = math.MinInt64 },
		"remote":          func(u *UploadUsage) { u.RemoteMiB = base.remoteMiB - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			a := base
			kind := "hold_released"
			if name == "remote" {
				a, err = a.Apply(UploadEvent{Hold: a.hold, Kind: kind})
				if err != nil {
					t.Fatal(err)
				}
				kind = "collected"
			}
			change(&a.usage)
			if got, err := a.Apply(UploadEvent{Hold: a.hold, Kind: kind}); err != ErrInvalid || got != a {
				t.Error("accepted unbacked release", got.Usage(), err)
			}
			if got, err := a.Reserve(b, a.usage, e, op); err != ErrInvalid || got != a {
				t.Error("accepted unbacked replay", err)
			}
		})
	}
}

func TestExportRowLimit(t *testing.T) {
	for _, scope := range []ExportScope{ExportBegin, ExportRead, ExportRelease} {
		f, r := exportCase(scope)
		m := &f.Evidence.Local
		m.Resources.DiskMiB = 1 << 20
		m.Source.RuntimeProfileSHA256 = m.Resources.SHA256()
		p := &m.Artifacts
		p.Root.Bytes = (1 << 40) - p.Memory.Bytes - p.State.Bytes - p.Data.Bytes
		for _, extra := range []int64{0, 1} {
			p.Root.Bytes += extra
			f.Owner = m.Source
			f.Evidence.LocalManifestSHA256 = m.SHA256()
			if f.Evidence.LocalManifestSHA256 == "" {
				t.Fatal("invalid fixture")
			}
			r.Command.LocalManifestSHA256 = f.Evidence.LocalManifestSHA256
			if scope != ExportBegin {
				f.Hold = r.Command.hold()
			}
			var want error
			if extra > 0 && scope != ExportRelease {
				want = ErrExportRequest
			}
			if err := CheckExportRequest(f, r, r.binding()); err != want {
				t.Errorf("%s at maximum + %d got %v want %v", scope, extra, err, want)
			}
		}
	}
}

func TestPublishRefusesOversizeBeforeFirstObject(t *testing.T) {
	e, in := publicationFixture()
	m := &e.Local
	m.Resources.DiskMiB = 1 << 20
	m.Source.RuntimeProfileSHA256 = m.Resources.SHA256()
	p := &m.Artifacts
	p.Data.Bytes = (1 << 40) - p.Memory.Bytes - p.State.Bytes - p.Root.Bytes + 1
	e.LocalManifestSHA256 = m.SHA256()
	if e.LocalManifestSHA256 == "" {
		t.Fatal("invalid fixture")
	}
	b := &fixtureStore{}
	if pin, err := PublishCheckpoint(t.Context(), b, e, in); err != ErrUploadCapacity || pin != "" || len(b.puts) != 0 {
		t.Fatalf("oversized publication returned %v with %d PUTs", err, len(b.puts))
	}
}
