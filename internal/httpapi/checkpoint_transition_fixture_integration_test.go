//go:build integration

package httpapi

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/resourcepolicy"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
	"strings"
	"testing"
	"time"
)

func transitionTestHash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func transitionHTTPFixture(t *testing.T) (*eventFixture, *x509.Certificate, string, hostruntime.CheckpointTransitionPolicy, hostruntime.CheckpointTransitionEvidence, string) {
	return transitionHTTPFixtureWithDisk(t, 3072)
}
func transitionHTTPFixtureWithDisk(t *testing.T, diskMiB int64) (*eventFixture, *x509.Certificate, string, hostruntime.CheckpointTransitionPolicy, hostruntime.CheckpointTransitionEvidence, string) {
	t.Helper()
	f := newEventFixture(t)
	db, ctx := f.db, f.ctx
	principal, e := f.service.Authenticate(ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	actor := principal.User.ID
	sourceArtifacts := hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("1", 64), Firecracker: strings.Repeat("2", 64), Jailer: strings.Repeat("3", 64), Kernel: strings.Repeat("4", 64), RootFS: strings.Repeat("5", 64), DataDisk: strings.Repeat("6", 64)}
	raw, _ := json.Marshal(sourceArtifacts)
	artifact := strings.Repeat("c", 32)
	if _, e = db.ExecContext(ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,$2,$1,'lab',$3,$4)`, artifact, actor, string(raw), transitionTestHash(sourceArtifacts)); e != nil {
		t.Fatal(e)
	}
	terminalQualifiedNode(t, db, ctx, "node-a", strings.Repeat("a", 32), "aa", string(raw))
	s := machines.NewStore(db)
	h := strings.Repeat("e", 64)
	shape := runtimeprofile.Legacy()
	envelope := hostruntime.ResourceEnvelope{Version: 1, Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 64 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 128 << 20, RuntimeBudgetBytes: 3 << 30}}, HostTotalBytes: 8 << 30, Fleet: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: diskMiB}, QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}, NodeExecutableSHA256: strings.Repeat("1", 64)}
	for _, path := range []string{"/", "/system.slice", "/system.slice/agents-cloud-helper.service", "/system.slice/agents-cloud-helper.service/persistent", "/system.slice/agents-cloud-helper.service/smoke", "/system.slice/agents-cloud-helper.service/supervisor", "/system.slice/agents-cloud-node.service"} {
		envelope.Cgroups = append(envelope.Cgroups, hostruntime.ResourceCgroup{Path: path, MemoryMax: "max", MemorySwapMax: "max"})
	}
	envelope.Cgroups[6].MemoryMax = "67108864"
	envelope.Cgroups[6].MemorySwapMax = "0"
	g := hostruntime.HostGeneration{Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdee", MachineIDHash: h, Architecture: "amd64", Kernel: "6.8", CPUIdentitySHA256: h, HelperSHA256: strings.Repeat("1", 64), ProfileSHA256: h, WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 1, CgroupDevice: 1, CgroupInode: 3, PreflightPolicySHA256: h, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), ResourceEnvelope: &envelope, Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("1", 64), Firecracker: strings.Repeat("2", 64), Jailer: strings.Repeat("3", 64), Kernel: strings.Repeat("4", 64), RootFS: strings.Repeat("5", 64), DataDisk: strings.Repeat("6", 64)}}
	sourceRaw, _ := json.Marshal(g)
	sourceSHA := transitionTestHash(g)
	if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET generation_sha256=$1,receipt=jsonb_set(receipt,'{host_generation}',$2::jsonb) WHERE node_id='node-a'`, sourceSHA, string(sourceRaw)); e != nil {
		t.Fatal("bind source qualification preimage", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1 WHERE id='node-a'`, sourceSHA); e != nil {
		t.Fatal("bind reported source generation", e)
	}
	if e := s.ConfigureQuota(ctx, actor, f.project, machines.Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal("configure project quota", e)
	}
	if e := s.ConfigureCapacity(ctx, actor, "node-a", machines.Capacity{VCPUs: 2, MemoryMiB: 1536, DiskMiB: diskMiB}); e != nil {
		t.Fatal("configure bounded fleet capacity", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id='node-a'`, sourceSHA, shape.SHA256()); e != nil {
		t.Fatal("advertise explicit runtime profile", e)
	}
	template, _, e := s.RegisterTemplate(ctx, actor, "transition-template", machines.TemplateSpec{Name: "transition", Pool: "lab", ArtifactPolicyID: artifact, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: 512, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()})
	if e != nil {
		t.Fatal(e)
	}
	cert := terminalNodeCert(t, db, ctx, "node-a")
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	s = machines.NewStoreWithSigner(db, signer)
	created, _, e := s.Create(ctx, actor, f.project, "initial", template.ID)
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
	report := terminalRuntimeReport(c, "running", true)
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	if _, _, e = s.ObserveRuntime(ctx, cert, report); e != nil {
		t.Fatal("observe explicit source profile", e)
	}
	cp, _, e := s.Suspend(ctx, actor, f.project, c.MachineID, "suspend")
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
	cp, _, e = s.Resume(ctx, actor, f.project, c.MachineID, "resume")
	if e != nil {
		t.Fatal("admit original resume attempt", e)
	}
	c = *cp.ResumeCommand
	cp = transitionHTTPRetire(t, f, s, cert, cp)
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
	if _, e = db.ExecContext(ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,$4,$1,'lab',$2,$3)`, targetPolicy, string(arts), transitionTestHash(target.Qualification.Artifacts), actor); e != nil {
		t.Fatal("approve target artifacts", e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) SELECT repeat('b',32),node_id,repeat('b',32),2,$1,repeat('e',64),jsonb_set(receipt,'{host_generation}',$2::jsonb),clock_timestamp(),clock_timestamp()+interval '15 minutes' FROM node_qualifications WHERE id=repeat('a',32)`, ev.TargetNodeGenerationSHA256, string(targetRaw)); e != nil {
		t.Fatal("record target qualification", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1,qualification_id=repeat('b',32),qualification_epoch=2,qualification_valid_until=clock_timestamp()+interval '15 minutes' WHERE id='node-a'`, ev.TargetNodeGenerationSHA256); e != nil {
		t.Fatal("activate target qualification", e)
	}
	f.handler.machines = s
	return f, cert, c.MachineID, p, ev, targetPolicy
}
func transitionHTTPRetire(t *testing.T, f *eventFixture, s *machines.Store, cert *x509.Certificate, cp machines.CheckpointOperation) machines.CheckpointOperation {
	t.Helper()
	principal, e := f.service.Authenticate(f.ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	c := *cp.ResumeCommand
	identity := c.CheckpointResume.ResumeIdentity()
	expected := checkpoint.Ownership{Version: 1, CheckpointID: cp.ID, ManifestSHA256: cp.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &cp.SuspendReceipt.SourceExit, Resume: &identity}
	pin := strings.Repeat("e", 64)
	cp, _, e = s.RetireCheckpointResume(f.ctx, principal.User.ID, f.project, c.MachineID, "retire", expected, pin, pin)
	if e != nil {
		t.Fatal(e)
	}
	q, _, e := s.PrepareCheckpointResumeRetirement(f.ctx, cert, cp.ID, cp.ResumeRetirementCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("e", 32), InventorySHA256: pin, PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeRetirement(f.ctx, cert, hostruntime.CheckpointResumeRetirementExecution{Command: q.Command, Preparation: prep}); e != nil {
		t.Fatal(e)
	}
	r := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q.Command, FenceSHA256: q.Command.FenceSHA256(), Preparation: prep, QuarantineSHA256: pin, RetainedDiskMiB: 128, CompletedAt: prep.PreparedAt.Add(time.Microsecond)}
	cp, _, e = s.CompleteCheckpointResumeRetirement(f.ctx, cert, r)
	if e != nil {
		t.Fatal(e)
	}
	return cp
}
