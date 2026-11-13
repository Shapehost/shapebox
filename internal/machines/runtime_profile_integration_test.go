//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
	"strings"
	"testing"
)

func TestRuntimeProfileTemplateImmutableRoundTrip(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	shape := runtimeprofile.Legacy()
	spec := TemplateSpec{Name: "explicit", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	first, replay, e := s.RegisterTemplate(ctx, "admin", "explicit-profile", spec)
	if e != nil || replay || first.Spec.RuntimeProfile == nil || *first.Spec.RuntimeProfile != shape {
		t.Fatal(first, replay, e)
	}
	second, replay, e := s.RegisterTemplate(ctx, "admin", "explicit-profile", spec)
	if e != nil || !replay || first.ID != second.ID {
		t.Fatal(second, replay, e)
	}
	other := shape
	other.PidsMax = 128
	spec.RuntimeProfile = &other
	spec.RuntimeProfileSHA256 = other.SHA256()
	if _, _, e = s.RegisterTemplate(ctx, "admin", "explicit-profile", spec); !errors.Is(e, ErrConflict) {
		t.Fatal("profile silently changed", e)
	}
	spec.MemoryMiB++
	if _, _, e = s.RegisterTemplate(ctx, "admin", "bad-profile", spec); !errors.Is(e, ErrInvalid) {
		t.Fatal("resource mismatch accepted", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_templates SET runtime_profile_sha256=NULL WHERE id=$1`, first.ID); e == nil {
		t.Fatal("partial SQL profile accepted")
	}
	// JSONB permits extra fields; the scanner must not normalize them away under
	// the original digest, including during idempotent registration replay.
	if _, e = db.ExecContext(ctx, `UPDATE machine_templates SET runtime_profile=runtime_profile || '{"unbound_resource":1}'::jsonb WHERE id=$1`, first.ID); e != nil {
		t.Fatal(e)
	}
	original := first.Spec
	if _, _, e = s.RegisterTemplate(ctx, "admin", "explicit-profile", original); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown stored profile field accepted", e)
	}
	if _, e = scanTemplate(db.QueryRowContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE id=$1`, first.ID)); !errors.Is(e, ErrInvalid) {
		t.Fatal("strict row scan accepted unknown field", e)
	}

}

func TestCandidateProfileRegisteredButNotAdmittedOrDiscovered(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	shape := runtimeprofile.Legacy()
	shape.PidsMax = 128
	spec := TemplateSpec{Name: "candidate", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	candidate, _, e := s.RegisterTemplate(ctx, "admin", "candidate-profile", spec)
	if e != nil {
		t.Fatal(e)
	}
	catalog, e := s.DiscoverTemplates(ctx, "operator", "project")
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range catalog.Templates {
		if v.ID == candidate.ID {
			t.Fatal("unqualified candidate discoverable")
		}
	}
	var before, after int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations`).Scan(&before); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", "candidate-create", candidate.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("known candidate ID admitted", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations`).Scan(&after); e != nil || after != before {
		t.Fatal("candidate reserved capacity", before, after, e)
	}
}

func TestLegacyCandidateKnownIDNotAdmitted(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	spec := TemplateSpec{Name: "legacy-candidate", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 2, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	candidate, _, e := s.RegisterTemplate(ctx, "admin", "legacy-candidate", spec)
	if e != nil {
		t.Fatal(e)
	}
	var before, after int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations`).Scan(&before); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", "legacy-candidate-create", candidate.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("unsupported legacy scalar shape admitted", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations`).Scan(&after); e != nil || before != after {
		t.Fatal("unsupported legacy candidate reserved", e)
	}
}

func TestExplicitProfileRequiresCurrentGenerationCapability(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	shape := runtimeprofile.Legacy()
	spec := TemplateSpec{Name: "fleet-only", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	template, _, e := s.RegisterTemplate(ctx, "admin", "fleet-template", spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", "missing-capability", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("single manager admitted", e)
	}
	set := func(generation string) {
		t.Helper()
		if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles',jsonb_build_array($1::text),'runtime_profiles_generation_sha256',$2::text) WHERE id='node-a'`, shape.SHA256(), generation); e != nil {
			t.Fatal(e)
		}
	}
	set(strings.Repeat("e", 64))
	if _, _, e = s.Create(ctx, "operator", "project", "stale-capability", template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("stale capability admitted", e)
	}
	set(strings.Repeat("d", 64))
	if _, _, e = s.Create(ctx, "operator", "project", "current-capability", template.ID); e != nil {
		t.Fatal("current capability denied", e)
	}
}

func TestCandidateRequiresMatchingQualifiedBase(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	shape := runtimeprofile.Legacy()
	shape.PidsMax = 128
	spec := TemplateSpec{Name: "qualified-candidate", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	candidate, _, e := s.RegisterTemplate(ctx, "admin", "qualified-candidate", spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles',jsonb_build_array($1::text),'runtime_profiles_generation_sha256',reported_generation) WHERE id='node-a'`, shape.SHA256()); e != nil {
		t.Fatal(e)
	}
	// A capability hint cannot qualify a candidate against the legacy receipt.
	if _, _, e = s.Create(ctx, "operator", "project", "hint-only-candidate", candidate.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("hint promoted candidate", e)
	}
	raw, _ := json.Marshal(shape)
	if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET receipt=jsonb_set(receipt,'{host_generation}',(receipt->'host_generation') || jsonb_build_object('runtime_profile',$1::jsonb,'runtime_profile_sha256',$2::text)) WHERE id=(SELECT qualification_id FROM nodes WHERE id='node-a')`, string(raw), shape.SHA256()); e != nil {
		t.Fatal(e)
	}
	catalog, e := s.DiscoverTemplates(ctx, "operator", "project")
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, v := range catalog.Templates {
		if v.ID == candidate.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("qualified candidate missing")
	}
	legacy := spec
	legacy.Name = "legacy-on-candidate"
	legacy.RuntimeProfile = nil
	legacy.RuntimeProfileSHA256 = ""
	old, _, e := s.RegisterTemplate(ctx, "admin", "legacy-on-candidate", legacy)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", "legacy-on-candidate", old.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("legacy command admitted on candidate base", e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", "qualified-candidate-create", candidate.ID); e != nil {
		t.Fatal("qualified candidate denied", e)
	}
}

func TestExplicitLegacyBaseRejectsOmittedCommandProfile(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	shape := runtimeprofile.Legacy()
	legacy := TemplateSpec{Name: "omitted-on-explicit-base", Pool: "lab", ArtifactPolicyID: policy, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB}
	omitted, _, e := s.RegisterTemplate(ctx, "admin", "omitted-on-explicit-base", legacy)
	if e != nil {
		t.Fatal(e)
	}
	explicit := legacy
	explicit.Name = "explicit-on-explicit-base"
	explicit.RuntimeProfile = &shape
	explicit.RuntimeProfileSHA256 = shape.SHA256()
	bound, _, e := s.RegisterTemplate(ctx, "admin", "explicit-on-explicit-base", explicit)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(shape)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET receipt=jsonb_set(receipt,'{host_generation}',(receipt->'host_generation') || jsonb_build_object('runtime_profile',$1::jsonb,'runtime_profile_sha256',$2::text)) WHERE id=(SELECT qualification_id FROM nodes WHERE id='node-a')`, string(raw), shape.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles',jsonb_build_array($1::text),'runtime_profiles_generation_sha256',reported_generation) WHERE id='node-a'`, shape.SHA256()); e != nil {
		t.Fatal(e)
	}
	var before, after int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations`).Scan(&before); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", "omitted-command-on-explicit-base", omitted.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("omitted identity admitted against explicit base", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations`).Scan(&after); e != nil || after != before {
		t.Fatal("rejected omitted identity reserved resources", before, after, e)
	}
	if _, _, e = s.Create(ctx, "operator", "project", "explicit-command-on-explicit-base", bound.ID); e != nil {
		t.Fatal("matching explicit legacy identity denied", e)
	}
}
