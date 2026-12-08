//go:build integration

package machines

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// registrationEvent is every stored column of one SEC-07 event except the
// chain columns, the event ID and the time, so a test pins the whole row.
type registrationEvent struct {
	ActorKind, ActorID, Authn, Session, Outcome, Reason, Project, TargetKind, TargetID, Operation, Request string
	Admin                                                                                                  bool
	Fingerprint                                                                                            int
	Details                                                                                                map[string]string
}

func registrationEvents(t *testing.T, ctx context.Context, db *sql.DB, action string) []registrationEvent {
	t.Helper()
	rows, e := db.QueryContext(ctx, `SELECT actor_kind,actor_id,authn_method,auth_session_id,outcome,reason_code,project_id,target_kind,target_id,operation_id,request_id,platform_admin,octet_length(node_cert_fingerprint),details::text FROM audit_events WHERE action=$1 ORDER BY seq`, action)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []registrationEvent
	for rows.Next() {
		var r registrationEvent
		var details string
		if e = rows.Scan(&r.ActorKind, &r.ActorID, &r.Authn, &r.Session, &r.Outcome, &r.Reason, &r.Project, &r.TargetKind, &r.TargetID, &r.Operation, &r.Request, &r.Admin, &r.Fingerprint, &details); e != nil {
			t.Fatal(e)
		}
		d := json.NewDecoder(strings.NewReader(details))
		d.UseNumber()
		row := auditRow{}
		if e = d.Decode(&row.Details); e != nil {
			t.Fatal(e)
		}
		r.Details = map[string]string{}
		for k := range row.Details {
			r.Details[k] = detail(row, k)
		}
		out = append(out, r)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}

// adminEvent is the expected row of a platform administrator's event in a
// store test (no HTTP request: no auth session, no request ID).
func adminEvent(target string, details map[string]string) registrationEvent {
	if details == nil {
		details = map[string]string{}
	}
	return registrationEvent{ActorKind: "user", ActorID: "admin", Authn: "none", Outcome: "succeeded", TargetKind: "", TargetID: target, Admin: true, Details: details}
}

func wantEvents(t *testing.T, ctx context.Context, db *sql.DB, action string, want ...registrationEvent) {
	t.Helper()
	got := registrationEvents(t, ctx, db, action)
	for i := range want {
		if want[i].TargetKind == "" {
			want[i].TargetKind = audit.Actions[action].TargetKind
		}
	}
	if len(want) == 0 && len(got) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s events:\n got %+v\nwant %+v", action, got, want)
	}
	auditChainVerifies(t, ctx, db)
}

// noAuditMention fails when s appears in any column of an event of action.
func noAuditMention(t *testing.T, ctx context.Context, db *sql.DB, action string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events a WHERE action=$1 AND strpos(to_jsonb(a)::text,$2)>0`, action, s).Scan(&n); e != nil || n != 0 {
			t.Fatalf("%q in %s events (%d, %v)", s, action, n, e)
		}
	}
}

func auditTransitionPolicy(now time.Time) hostruntime.CheckpointTransitionPolicy {
	return hostruntime.CheckpointTransitionPolicy{Version: 1, PolicyID: strings.Repeat("8", 32), Contract: hostruntime.CheckpointTransitionContract, SourceHelperSHA256: strings.Repeat("a", 64), TargetHelperSHA256: strings.Repeat("b", 64), AuditEvidenceSHA256: strings.Repeat("c", 64), AllowCgroupRecreation: true, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
}

// SEC-07 S3: template registration had no chained record (design §1.2). A
// registration records template.register with the administrator, the
// stored sizes, the artifact policy and, when set, the network mode and the
// runtime profile digest. The exact replay, a changed spec under the same
// key, a non-administrator and an unknown artifact policy record nothing;
// the template name and pool never reach the chain.
func TestAuditTemplateRegister(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	const name = "template-name-not-in-chain"
	spec := TemplateSpec{Name: name, Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	key := strings.Repeat("7", 32)
	if _, _, e := s.RegisterTemplate(ctx, "operator", key, spec); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator registration", e)
	}
	unknown := spec
	unknown.ArtifactPolicyID = strings.Repeat("d", 32)
	if _, _, e := s.RegisterTemplate(ctx, "admin", key, unknown); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown artifact policy", e)
	}
	wantEvents(t, ctx, db, "template.register")

	plain, replayed, e := s.RegisterTemplate(ctx, "admin", key, spec)
	if e != nil || replayed {
		t.Fatal(plain, replayed, e)
	}
	again, replayed, e := s.RegisterTemplate(ctx, "admin", key, spec)
	if e != nil || !replayed || again.ID != plain.ID {
		t.Fatal("replay", again, replayed, e)
	}
	changed := spec
	changed.VCPUs = 2
	if _, _, e = s.RegisterTemplate(ctx, "admin", key, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed spec", e)
	}

	network := spec
	network.NetworkMode = "restricted_ipv4_egress"
	network.DiskMiB, network.SnapshotMiB = 300, 600
	restricted, _, e := s.RegisterTemplate(ctx, "admin", strings.Repeat("6", 32), network)
	if e != nil {
		t.Fatal(e)
	}
	shape := hostruntime.AndroidRuntimeShape()
	profiled := TemplateSpec{Name: name, Pool: "lab", ArtifactPolicyID: policy, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	android, _, e := s.RegisterTemplate(ctx, "admin", strings.Repeat("5", 32), profiled)
	if e != nil {
		t.Fatal(e)
	}
	n := func(v int64) string { return strconv.FormatInt(v, 10) }
	wantEvents(t, ctx, db, "template.register",
		adminEvent(plain.ID, map[string]string{"artifact_policy_id": policy, "vcpus": "1", "memory_mib": "256", "overhead_mib": "512", "disk_mib": "256", "snapshot_mib": "512"}),
		adminEvent(restricted.ID, map[string]string{"artifact_policy_id": policy, "vcpus": "1", "memory_mib": "256", "overhead_mib": "512", "disk_mib": "300", "snapshot_mib": "600", "network_mode": "restricted_ipv4_egress"}),
		adminEvent(android.ID, map[string]string{"artifact_policy_id": policy, "vcpus": n(shape.VCPUs), "memory_mib": n(shape.MemoryMiB), "overhead_mib": n(shape.OverheadMiB), "disk_mib": n(shape.DiskMiB), "snapshot_mib": n(shape.SnapshotMiB), "runtime_profile_sha256": shape.SHA256()}),
	)
	noAuditMention(t, ctx, db, "template.register", name, `"lab"`, key)
	var digest []byte
	if e = db.QueryRowContext(ctx, `SELECT request_sha256 FROM machine_templates WHERE id=$1`, plain.ID).Scan(&digest); e != nil {
		t.Fatal(e)
	}
	noAuditMention(t, ctx, db, "template.register", hex.EncodeToString(digest))
}

// SEC-07 S3: checkpoint transition policy approval and revocation record
// transition_policy.create (the policy digest and helper pair) and
// transition_policy.revoke, each once. The exact replay of an approval, a
// changed policy under the same key, a second revocation and a
// non-administrator record nothing; the pool name never reaches the chain.
func TestAuditTransitionPolicyCreateAndRevoke(t *testing.T) {
	s, db, ctx, _ := admissionFixture(t)
	p := auditTransitionPolicy(time.Now().UTC().Truncate(time.Second))
	const pool = "pool-name-not-in-chain"
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "operator", pool, "approve", p); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator approval", e)
	}
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", pool, "approve", p); e != nil {
		t.Fatal(e)
	}
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", pool, "approve", p); e != nil {
		t.Fatal("replay", e)
	}
	changed := p
	changed.AllowCgroupRecreation = false
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", pool, "approve", changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed policy", e)
	}
	wantEvents(t, ctx, db, "transition_policy.create", adminEvent(p.PolicyID, map[string]string{"policy_sha256": p.SHA256(), "source_helper_sha256": p.SourceHelperSHA256, "target_helper_sha256": p.TargetHelperSHA256}))
	noAuditMention(t, ctx, db, "transition_policy.create", pool, "approve")

	if e := s.RevokeCheckpointTransitionPolicy(ctx, "operator", p.PolicyID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator revoke", e)
	}
	if e := s.RevokeCheckpointTransitionPolicy(ctx, "admin", strings.Repeat("9", 32)); e == nil {
		t.Fatal("unknown policy revoked")
	}
	wantEvents(t, ctx, db, "transition_policy.revoke")
	if e := s.RevokeCheckpointTransitionPolicy(ctx, "admin", p.PolicyID); e != nil {
		t.Fatal(e)
	}
	if e := s.RevokeCheckpointTransitionPolicy(ctx, "admin", p.PolicyID); e != nil {
		t.Fatal("repeat revoke", e)
	}
	wantEvents(t, ctx, db, "transition_policy.revoke", adminEvent(p.PolicyID, nil))
	var revoker string
	if e := db.QueryRowContext(ctx, `SELECT issuer_id FROM checkpoint_transition_policy_revocations WHERE policy_id=$1`, p.PolicyID).Scan(&revoker); e != nil || revoker != "admin" {
		t.Fatal("revocation", revoker, e)
	}
}

// SEC-07 S3, fail closed (design Q11): with the chain head held past the
// lock timeout, template registration and transition policy approval and
// revocation fail with audit.ErrHeadBusy and commit nothing; once the head
// is free, the same requests go through and each records one event.
func TestAuditRegistrationsRollBackWithoutTheirEvent(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	p := auditTransitionPolicy(time.Now().UTC().Truncate(time.Second))
	revoked := p
	revoked.PolicyID = strings.Repeat("4", 32)
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "revoked", revoked); e != nil {
		t.Fatal(e)
	}
	spec := TemplateSpec{Name: "busy", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	scalar := func(q string, args ...any) int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, q, args...).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	holder, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Rollback()
	if _, e = holder.ExecContext(ctx, `SELECT 1 FROM audit_chain_head FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	audit.Configure(audit.Recorder{LockTimeout: 200 * time.Millisecond})
	defer audit.Configure(audit.Recorder{})

	if _, _, e = s.RegisterTemplate(ctx, "admin", "busy", spec); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("register", e)
	}
	if n := scalar(`SELECT count(*) FROM machine_templates`); n != 0 {
		t.Fatal("template committed without its event", n)
	}
	if e = s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "busy", p); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("approve", e)
	}
	if n := scalar(`SELECT count(*) FROM checkpoint_transition_policies WHERE id=$1`, p.PolicyID); n != 0 {
		t.Fatal("policy committed without its event", n)
	}
	if e = s.RevokeCheckpointTransitionPolicy(ctx, "admin", revoked.PolicyID); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("revoke", e)
	}
	if n := scalar(`SELECT count(*) FROM checkpoint_transition_policy_revocations`); n != 0 {
		t.Fatal("revocation committed without its event", n)
	}

	if e = holder.Rollback(); e != nil {
		t.Fatal(e)
	}
	if _, replayed, e := s.RegisterTemplate(ctx, "admin", "busy", spec); e != nil || replayed {
		t.Fatal("register after release", replayed, e)
	}
	if e = s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "busy", p); e != nil {
		t.Fatal(e)
	}
	if e = s.RevokeCheckpointTransitionPolicy(ctx, "admin", revoked.PolicyID); e != nil {
		t.Fatal(e)
	}
	for action, want := range map[string]int{"template.register": 1, "transition_policy.create": 2, "transition_policy.revoke": 1} {
		if n := len(registrationEvents(t, ctx, db, action)); n != want {
			t.Fatal(action, n, want)
		}
	}
	auditChainVerifies(t, ctx, db)
}
