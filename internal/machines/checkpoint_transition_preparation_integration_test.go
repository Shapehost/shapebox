//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"strings"
	"testing"
	"time"
)

func transitionTestHash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// transitionSource is the source half of transitionPreparationFixture: a
// qualified source generation, a suspended checkpoint and its admitted original
// resume attempt, before any retirement. Tests that need the CP state between
// resume admission and retirement (G4b) start here and call target after it.
type transitionSource struct {
	s          *Store
	db         *sql.DB
	ctx        context.Context
	cert       *x509.Certificate
	resume     Command
	generation hostruntime.HostGeneration
	sourceSHA  string
	compat     checkpoint.Compatibility
	manifest   checkpoint.Manifest
}

func transitionPreparationFixture(t *testing.T, previousLegacyDisposal ...bool) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, hostruntime.CheckpointTransitionPolicy, hostruntime.CheckpointTransitionEvidence, string) {
	t.Helper()
	f := newTransitionSource(t, len(previousLegacyDisposal) > 2 && previousLegacyDisposal[2])
	s, db, ctx, cert, c := f.s, f.db, f.ctx, f.cert, f.resume
	cp := disposalRetireAttempt(t, s, db, ctx, cert, c, "retire")
	if len(previousLegacyDisposal) > 0 && previousLegacyDisposal[0] {
		old, _, err := s.DisposeCheckpointResume(ctx, "admin", execProject, c.MachineID, "old-disposal", cp.ResumeRetirementReceipt.Command.OperationID)
		if err != nil {
			t.Fatal("old disposal", err)
		}
		q, _, err := s.PrepareCheckpointResumeDisposal(ctx, cert, old.OperationID, old.Command.SHA256())
		if err != nil {
			t.Fatal("old disposal prepare", err)
		}
		// The live variant keeps the server-issued window, which outlasts the
		// rest of the fixture. The expiring variant shortens it so the fixture
		// can wait it out; a refusal that arrives only after that short window
		// closed has no side effects and is retried with a longer window.
		expire := len(previousLegacyDisposal) < 2 || previousLegacyDisposal[1]
		for window := 150 * time.Millisecond; ; window *= 4 {
			if expire {
				q.ExpiresAt = shortExpiry(window)
				raw, _ := json.Marshal(q)
				if _, err = db.ExecContext(ctx, `UPDATE checkpoint_resume_disposals SET preparation_request=$2 WHERE operation_id=$1`, old.OperationID, string(raw)); err != nil {
					t.Fatal(err)
				}
			}
			p := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: old.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), InventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
			if _, err = s.AuthorizeCheckpointResumeDisposal(ctx, cert, hostruntime.CheckpointResumeDisposalExecution{Command: old.Command, Preparation: p}); err == nil {
				break
			}
			if !expire || !errors.Is(err, ErrConflict) || time.Now().Before(q.ExpiresAt) || window*4 > 10*time.Second {
				t.Fatal("old disposal grant", err)
			}
			t.Logf("%v window closed before authorization; retrying with a longer window", window)
		}
		if expire {
			time.Sleep(time.Until(q.ExpiresAt) + time.Millisecond)
		}
	}

	p, ev, targetPolicy := f.target(t, cp)
	return s, db, ctx, cert, c, p, ev, targetPolicy
}

func newTransitionSource(t *testing.T, largeFleet bool) transitionSource {
	t.Helper()
	s, db, ctx, artifact := admissionFixture(t)
	h := strings.Repeat("e", 64)
	shape := runtimeprofile.Legacy()
	envelope := hostruntime.ResourceEnvelope{Version: 1, Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 64 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 128 << 20, RuntimeBudgetBytes: 3 << 30}}, HostTotalBytes: 8 << 30, Fleet: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}, QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}, NodeExecutableSHA256: strings.Repeat("1", 64)}
	// Collection fixtures reserve simultaneous historical and successor captures.
	if largeFleet {
		envelope.Fleet.DiskMiB = 8192
	}
	for _, path := range []string{"/", "/system.slice", "/system.slice/agents-cloud-helper.service", "/system.slice/agents-cloud-helper.service/persistent", "/system.slice/agents-cloud-helper.service/smoke", "/system.slice/agents-cloud-helper.service/supervisor", "/system.slice/agents-cloud-node.service"} {
		envelope.Cgroups = append(envelope.Cgroups, hostruntime.ResourceCgroup{Path: path, MemoryMax: "max", MemorySwapMax: "max"})
	}
	envelope.Cgroups[6].MemoryMax = "67108864"
	envelope.Cgroups[6].MemorySwapMax = "0"
	g := hostruntime.HostGeneration{Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdee", MachineIDHash: h, Architecture: "amd64", Kernel: "6.8", CPUIdentitySHA256: h, HelperSHA256: strings.Repeat("1", 64), ProfileSHA256: h, WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 1, CgroupDevice: 1, CgroupInode: 3, PreflightPolicySHA256: h, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), ResourceEnvelope: &envelope, Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("1", 64), Firecracker: strings.Repeat("2", 64), Jailer: strings.Repeat("3", 64), Kernel: strings.Repeat("4", 64), RootFS: strings.Repeat("5", 64), DataDisk: strings.Repeat("6", 64)}}
	sourceRaw, _ := json.Marshal(g)
	sourceSHA := transitionTestHash(g)
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Generation: `$2`, Receipt: `jsonb_set(q.receipt,'{host_generation}',$3::jsonb)`, Args: []any{sourceSHA, string(sourceRaw)}})

	if _, e := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1 WHERE id='node-a'`, sourceSHA); e != nil {
		t.Fatal("bind reported source generation", e)
	}
	for _, q := range []string{`INSERT INTO projects(id,name) VALUES('` + execProject + `','transition')`, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('` + execProject + `','operator','operator'),('` + execProject + `','admin','owner')`} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal("create project and memberships", e)
		}
	}
	if e := s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal("configure project quota", e)
	}
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 2, MemoryMiB: 1536, DiskMiB: envelope.Fleet.DiskMiB}); e != nil {
		t.Fatal("configure bounded fleet capacity", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id='node-a'`, sourceSHA, shape.SHA256()); e != nil {
		t.Fatal("advertise explicit runtime profile", e)
	}
	template := admissionTemplate(t, s, ctx, artifact, TemplateSpec{Name: "transition", Pool: "lab", ArtifactPolicyID: artifact, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: 512, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()})
	cert := deliveryCert(t, db, ctx, "node-a")
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	s = NewStoreWithSigner(db, signer)
	created, _, e := s.Create(ctx, "operator", execProject, "initial", template.ID)
	if e != nil {
		t.Fatal("create transition source", e)
	}
	pending, e := s.NextCommand(ctx, cert)
	if e != nil || pending == nil || pending.MachineID != created.ID {
		t.Fatal("source command", e)
	}
	c := *pending
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal("ack source", e)
	}
	report := runtimeReport(c, "running", true)
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	if _, _, e = s.ObserveRuntime(ctx, cert, report); e != nil {
		t.Fatal("observe explicit source profile", e)
	}
	cp, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "suspend")
	if e != nil {
		t.Fatal("suspend source", e)
	}
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: g.MachineIDHash, HostBootID: g.BootID, HostKernel: g.Kernel, CPUFingerprintSHA256: g.CPUIdentitySHA256, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: cp.Discovery, RequestSHA256: cp.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: cp.Discovery.Source.ProfileSHA256, GuestBootID: cp.Discovery.Source.GuestBootID, ObservedAt: cp.Discovery.IssuedAt}
	cp, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d)
	if e != nil {
		t.Fatal("complete source discovery", e)
	}
	sc := *cp.SuspendCommand
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: cp.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	if _, e = s.AuthorizeSuspend(ctx, cert, cp.ID, sc.SHA256()); e != nil {
		t.Fatal("authorize source suspension", e)
	}
	suspended := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: sc.IssuedAt}, CompletedAt: sc.IssuedAt}
	if _, _, e = s.CompleteSuspend(ctx, cert, suspended); e != nil {
		t.Fatal("complete source suspension", e)
	}
	cp, _, e = s.Resume(ctx, "operator", execProject, c.MachineID, "resume")
	if e != nil {
		t.Fatal("admit original resume attempt", e)
	}
	c = *cp.ResumeCommand
	return transitionSource{s: s, db: db, ctx: ctx, cert: cert, resume: c, generation: g, sourceSHA: sourceSHA, compat: compat, manifest: manifest}
}

// target records the approved target generation (the handoff's outcome) for
// the retired checkpoint cp and returns the policy, the evidence and the
// target artifact policy ID.
func (f transitionSource) target(t *testing.T, cp CheckpointOperation) (hostruntime.CheckpointTransitionPolicy, hostruntime.CheckpointTransitionEvidence, string) {
	t.Helper()
	db, ctx, c, g, compat, manifest, sourceSHA := f.db, f.ctx, f.resume, f.generation, f.compat, f.manifest, f.sourceSHA
	h := strings.Repeat("e", 64)
	var e error
	root := g
	root.WorkspaceInode = 4
	root.ProfileSHA256 = strings.Repeat("f", 64)
	source := hostruntime.CheckpointTransitionEnvironment{Root: root, Qualification: g, RootToLaneBindingSHA256: h, ProvenanceSHA256: h, Compatibility: compat}
	var target hostruntime.CheckpointTransitionEnvironment
	b, _ := json.Marshal(source)
	json.Unmarshal(b, &target)
	for _, v := range []*hostruntime.HostGeneration{&target.Root, &target.Qualification} {
		v.HelperSHA256 = strings.Repeat("7", 64)
		v.Artifacts.Helper = v.HelperSHA256
		v.ResourceEnvelope.NodeExecutableSHA256 = v.HelperSHA256
		v.CgroupInode = 9
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := hostruntime.CheckpointTransitionPolicy{Version: 1, PolicyID: strings.Repeat("8", 32), Contract: hostruntime.CheckpointTransitionContract, SourceHelperSHA256: g.HelperSHA256, TargetHelperSHA256: target.Root.HelperSHA256, AuditEvidenceSHA256: h, AllowCgroupRecreation: true, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	ev := hostruntime.CheckpointTransitionEvidence{Version: 1, NodeID: c.NodeID, CheckpointID: cp.ID, ManifestSHA256: manifest.SHA256(), ExpectedOwnershipSHA256: checkpoint.OwnershipSHA256(*cp.RetryOwnership), SourceNodeGenerationSHA256: sourceSHA, TargetNodeGenerationSHA256: transitionTestHash(target.Qualification), PolicySHA256: p.SHA256(), Source: source, Target: target}
	if e = hostruntime.ValidateCheckpointTransitionDiff(p, ev); e != nil {
		t.Fatal("transition fixture", e)
	}
	targetRaw, _ := json.Marshal(target.Qualification)
	arts, _ := json.Marshal(target.Qualification.Artifacts)
	targetPolicy := strings.Repeat("9", 32)
	if _, e = db.ExecContext(ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,'admin',$1,'lab',$2,$3)`, targetPolicy, string(arts), transitionTestHash(target.Qualification.Artifacts)); e != nil {
		t.Fatal("approve target artifacts", e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) SELECT repeat('b',32),node_id,repeat('b',32),2,$1,repeat('e',64),jsonb_set(receipt,'{host_generation}',$2::jsonb),clock_timestamp(),clock_timestamp()+interval '15 minutes' FROM node_qualifications WHERE id=repeat('a',32)`, ev.TargetNodeGenerationSHA256, string(targetRaw)); e != nil {
		t.Fatal("record target qualification", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1,qualification_id=repeat('b',32),qualification_epoch=2,qualification_valid_until=clock_timestamp()+interval '15 minutes' WHERE id='node-a'`, ev.TargetNodeGenerationSHA256); e != nil {
		t.Fatal("activate target qualification", e)
	}
	return p, ev, targetPolicy
}
func TestCheckpointTransitionPreparationAuthorityAndNoAdmission(t *testing.T) {
	s, db, ctx, cert, c, p, ev, artifact := transitionPreparationFixture(t)
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "operator", "lab", "approve", p); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator approval", e)
	}
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "approve", p); e != nil {
		t.Fatal(e)
	}
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "approve", p); e != nil {
		t.Fatal("policy replay", e)
	}
	snapshot := func() string {
		var raw string
		e := db.QueryRowContext(ctx, `SELECT jsonb_build_object('machines',(SELECT jsonb_agg(to_jsonb(m)) FROM machines m),'holds',(SELECT jsonb_agg(to_jsonb(r)) FROM machine_reservations r),'attempts',(SELECT jsonb_agg(to_jsonb(a)) FROM checkpoint_resume_attempts a),'operations',(SELECT count(*) FROM operations),'outbox',(SELECT count(*) FROM outbox_events))::text`).Scan(&raw)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	before := snapshot()
	if _, _, e := s.PrepareCheckpointTransition(ctx, "operator", execProject, c.MachineID, "prepare", p.PolicyID, artifact, ev); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator evidenceapproval", e)
	}
	r, replay, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, c.MachineID, "prepare", p.PolicyID, artifact, ev)
	if e != nil || replay {
		t.Fatal("prepare", e)
	}
	again, replay, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, c.MachineID, "prepare", p.PolicyID, artifact, ev)
	if e != nil || !replay || again.ID != r.ID {
		t.Fatal("replay", e)
	}
	changed := ev
	changed.Target.ProvenanceSHA256 = strings.Repeat("a", 64)
	if _, _, e = s.PrepareCheckpointTransition(ctx, "admin", execProject, c.MachineID, "prepare", p.PolicyID, artifact, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed key", e)
	}
	// Another node's valid certificate naming this preparation gets exactly
	// the unknown-identifier refusal, and accepts nothing (SEC-61, SEC-05).
	other := crossNodeCert(t, db, ctx)
	if _, e = s.AcceptCheckpointTransitionPreparation(ctx, other, r.ID, ev.SHA256()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other node's preparation", e)
	}
	if _, e = s.AcceptCheckpointTransitionPreparation(ctx, other, strings.Repeat("e", 32), ev.SHA256()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown preparation", e)
	}
	var acceptances int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_preparation_acceptances WHERE preparation_id=$1`, r.ID).Scan(&acceptances); e != nil || acceptances != 0 {
		t.Fatal("another node's refusal accepted the preparation", acceptances, e)
	}
	accepted, e := s.AcceptCheckpointTransitionPreparation(ctx, cert, r.ID, ev.SHA256())
	if e != nil || accepted.AcceptedAt == nil {
		t.Fatal("accept", e)
	}
	if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, r.ID, strings.Repeat("f", 64)); !errors.Is(e, ErrConflict) {
		t.Fatal("wronghash", e)
	}
	if e = s.RevokeCheckpointTransitionPolicy(ctx, "admin", p.PolicyID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, r.ID, ev.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("revoked replay", e)
	}
	if snapshot() != before {
		t.Fatal("preparation admitted work or changed holds")
	}
	for _, table := range []string{"checkpoint_transition_policies", "checkpoint_transition_policy_revocations", "checkpoint_transition_preparations", "checkpoint_transition_preparation_acceptances"} {
		if _, e = db.ExecContext(ctx, "DELETE FROM "+table); e == nil {
			t.Fatal("mutable history", table)
		}
	}
}

func TestCheckpointTransitionPreparationRechecksAuthority(t *testing.T) {
	for _, reason := range []string{"issuer-demoted", "policy-issuer-disabled", "node-generation", "qualification-expired", "artifact-revoked", "maintenance", "wrong-node"} {
		t.Run(reason, func(t *testing.T) {
			s, db, ctx, cert, c, p, ev, artifact := transitionPreparationFixture(t)
			if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "approve", p); e != nil {
				t.Fatal(e)
			}
			r, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, c.MachineID, "prepare", p.PolicyID, artifact, ev)
			if e != nil {
				t.Fatal(e)
			}
			query := ""
			switch reason {
			case "issuer-demoted":
				query = "UPDATE project_memberships SET role='viewer' WHERE user_id='admin'"
			case "policy-issuer-disabled":
				query = "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='admin'"
			case "node-generation":
				query = "UPDATE nodes SET reported_generation=repeat('f',64) WHERE id='node-a'"
			case "qualification-expired":
				query = "UPDATE nodes SET qualification_valid_until=clock_timestamp()-interval '1 second' WHERE id='node-a'"
			case "artifact-revoked":
				query = "UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id='" + artifact + "'"
			case "maintenance":
				query = "UPDATE node_capacities SET maintenance=true WHERE node_id='node-a'"
			case "wrong-node":
				cert = nil
			}
			if query != "" {
				if _, e = db.ExecContext(ctx, query); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, r.ID, ev.SHA256()); e == nil {
				t.Fatal("stale authority accepted")
			}
			var n int
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_preparation_acceptances WHERE preparation_id=$1`, r.ID).Scan(&n); e != nil || n != 0 {
				t.Fatal("refusal persisted acceptance", e, n)
			}
		})
	}
}
