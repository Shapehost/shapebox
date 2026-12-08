//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// multiGenerationGolden is the generation pair pinned by
// hostruntime.TestMultiGenerationLineageGolden (one constructor, shared with
// the Linux-root lineage fixture). Every digest is derived from its preimage.
type multiGenerationGolden struct {
	FleetProfile           hostruntime.Profile               `json:"fleet_profile"`
	FleetProfileSHA256     string                            `json:"fleet_profile_sha256"`
	LaneProfileSHA256      string                            `json:"lane_profile_sha256"`
	LaneDirectory          hostruntime.RecoveryRootComponent `json:"lane_directory"`
	SourceHelperSHA256     string                            `json:"source_helper_sha256"`
	TargetHelperSHA256     string                            `json:"target_helper_sha256"`
	AllowCgroupRecreation  bool                              `json:"allow_cgroup_recreation"`
	SourceRoot             hostruntime.HostGeneration        `json:"source_root"`
	SourceLane             hostruntime.HostGeneration        `json:"source_lane"`
	TargetRoot             hostruntime.HostGeneration        `json:"target_root"`
	TargetLane             hostruntime.HostGeneration        `json:"target_lane"`
	SourceGenerationSHA256 string                            `json:"source_generation_sha256"`
	TargetGenerationSHA256 string                            `json:"target_generation_sha256"`
}

func loadMultiGenerationGolden(t *testing.T) multiGenerationGolden {
	t.Helper()
	raw, e := os.ReadFile("../hostruntime/testdata/multi-generation-lineage.json")
	if e != nil {
		t.Fatal(e)
	}
	var g multiGenerationGolden
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if e = d.Decode(&g); e != nil {
		t.Fatal("golden lineage", e)
	}
	if rebootTestHash(g.SourceLane) != g.SourceGenerationSHA256 || rebootTestHash(g.TargetLane) != g.TargetGenerationSHA256 || g.SourceGenerationSHA256 == g.TargetGenerationSHA256 || rebootTestHash(g.FleetProfile) != g.FleetProfileSHA256 {
		t.Fatal("golden lineage digests are not derived from their preimages")
	}
	return g
}

// multiGenerationLineagePG is a control plane whose node was qualified, on one
// boot, on both lane generations of a helper upgrade (through the real
// Heartbeat, Challenge and AcceptQualification), and whose machine crossed
// that upgrade by a checkpoint transition that the real admission, delivery
// and collection transactions admitted, authorized, completed and collected
// (the design's G1 "collected" class). Step 1 of
// docs/design/multi-generation-reboot-contract.md: test-only.
type multiGenerationLineagePG struct {
	s          *Store
	db         *sql.DB
	ctx        context.Context
	cert       *x509.Certificate
	gold       multiGenerationGolden
	start      Command // the machine's first incarnation, on the source lane generation
	transition TransitionOperation
	successor  CheckpointOperation
	owner      hostruntime.RecoveryOwnerProfile
}

const multiGenerationOwnerUID = 65536

func multiGenerationQualify(t *testing.T, es *enrollment.Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, seq int64, key string, g hostruntime.HostGeneration) {
	t.Helper()
	hash := rebootTestHash(g)
	caps, _ := json.Marshal(map[string]any{"host_generation_sha256": hash, "runtime_profiles_generation_sha256": hash, "runtime_profiles": []string{g.RuntimeProfileSHA256}})
	if _, e := es.Heartbeat(ctx, cert, seq, caps); e != nil {
		t.Fatal("heartbeat", e)
	}
	q, e := es.Challenge(ctx, cert, key, hash)
	if e != nil {
		t.Fatal("qualification challenge", e)
	}
	r := hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: q.ID, ProfileSHA256: g.ProfileSHA256, HostGeneration: &g, GenerationSHA256: hash, StartedAt: q.IssuedAt.Add(time.Millisecond), CompletedAt: q.IssuedAt.Add(2 * time.Millisecond), Success: true, Evidence: hostruntime.Evidence{Storage: &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, GuestReady: true, GuestBootID: g.BootID, BlockProbeVerified: true, CleanupVerified: true, VMState: "Running", RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}, Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}}}}
	if !r.ValidQualificationEvidence() {
		t.Fatal("lineage qualification receipt fixture")
	}
	if _, e = es.AcceptQualification(ctx, cert, r); e != nil {
		t.Fatal("accept qualification", e)
	}
	var state string
	if e = db.QueryRowContext(ctx, `SELECT state FROM node_inventory WHERE id='node-a'`).Scan(&state); e != nil || state != "Ready" {
		t.Fatal("node not Ready on the qualified generation", state, e)
	}
}

func newMultiGenerationLineagePG(t *testing.T) multiGenerationLineagePG {
	t.Helper()
	s, db, ctx, _ := admissionFixture(t)
	gold := loadMultiGenerationGolden(t)
	es := enrollment.NewStore(db, nil)
	shape := runtimeprofile.Legacy()
	if *gold.FleetProfile.RuntimeProfile != shape {
		t.Fatal("golden lineage is not on the legacy shape")
	}
	for _, q := range []string{`INSERT INTO projects(id,name) VALUES('` + execProject + `','lineage')`, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('` + execProject + `','operator','operator'),('` + execProject + `','admin','owner')`} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	if e := s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	source, e := es.ApproveArtifacts(ctx, "admin", "lab", strings.Repeat("1", 32), *gold.SourceLane.Artifacts)
	if e != nil {
		t.Fatal("approve source artifacts", e)
	}
	target, e := es.ApproveArtifacts(ctx, "admin", "lab", strings.Repeat("2", 32), *gold.TargetLane.Artifacts)
	if e != nil {
		t.Fatal("approve target artifacts", e)
	}
	cert := deliveryCert(t, db, ctx, "node-a")
	multiGenerationQualify(t, es, db, ctx, cert, 10, strings.Repeat("3", 32), gold.SourceLane)
	if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 2, MemoryMiB: 1536, DiskMiB: gold.SourceLane.ResourceEnvelope.Fleet.DiskMiB}); e != nil {
		t.Fatal("configure bounded fleet capacity", e)
	}
	template := admissionTemplate(t, s, ctx, source.ID, TemplateSpec{Name: "lineage", Pool: "lab", ArtifactPolicyID: source.ID, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: 512, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()})
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	s = NewStoreWithSigner(db, signer)
	created, _, e := s.Create(ctx, "operator", execProject, "lineage", template.ID)
	if e != nil {
		t.Fatal("create lineage machine", e)
	}
	pending, e := s.NextCommand(ctx, cert)
	if e != nil || pending == nil || pending.MachineID != created.ID {
		t.Fatal("lineage start command", e)
	}
	c := *pending
	if c.NodeGeneration != gold.SourceGenerationSHA256 {
		t.Fatal("machine not admitted on the source lane generation")
	}
	// The owner's derived workspace profile, exactly as the reboot graph
	// derives it; the runtime reports it, so every checkpoint binds it.
	f := hostruntime.RecoveryOwnerProfile{Directory: hostruntime.RecoveryRootComponent{Path: gold.FleetProfile.Workspace + "/fleet/" + c.OperationID, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 4}, Mode: 0700}, OwnerOperationID: c.OperationID, ProjectID: execProject, MachineID: c.MachineID, RuntimeUID: multiGenerationOwnerUID, RuntimeGID: multiGenerationOwnerUID, NetworkMode: "isolated_no_nic", RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), RouteSHA256: strings.Repeat("a", 64)}
	derived := gold.FleetProfile
	derived.Workspace = f.Directory.Path
	derived.UID, derived.GID = f.RuntimeUID, f.RuntimeGID
	derived.RuntimeProfile = &shape
	derived.RuntimeProfileSHA256 = shape.SHA256()
	derived.PersistentNetworkMode = f.NetworkMode
	f.ProfileSHA256 = rebootTestHash(derived)
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal("ack lineage start", e)
	}
	report := runtimeReport(c, "running", true)
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	report.Status.ProfileSHA256 = f.ProfileSHA256
	if _, _, e = s.ObserveRuntime(ctx, cert, report); e != nil {
		t.Fatal("observe lineage runtime", e)
	}
	src := gold.SourceLane
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: src.MachineIDHash, HostBootID: src.BootID, HostKernel: src.Kernel, CPUFingerprintSHA256: src.CPUIdentitySHA256, MicrocodeFingerprintSHA256: rebootTestHash("microcode"), FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: rebootTestHash("device layout")}
	cp, _, e := s.Suspend(ctx, "operator", execProject, c.MachineID, "suspend")
	if e != nil {
		t.Fatal("suspend lineage source", e)
	}
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: cp.Discovery, RequestSHA256: cp.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: cp.Discovery.Source.ProfileSHA256, GuestBootID: cp.Discovery.Source.GuestBootID, ObservedAt: cp.Discovery.IssuedAt}
	if cp, _, e = s.CompleteCheckpointDiscovery(ctx, cert, d); e != nil {
		t.Fatal("complete lineage discovery", e)
	}
	sc := *cp.SuspendCommand
	payload := rebootTestHash("checkpoint payload")
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: cp.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: payload}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: payload}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: payload}, State: checkpoint.Artifact{Bytes: 4096, SHA256: payload}}}
	if manifest.Source.NodeGenerationSHA256 != gold.SourceGenerationSHA256 || manifest.Source.ProfileSHA256 != f.ProfileSHA256 {
		t.Fatal("source checkpoint not bound to the source lane generation and owner profile")
	}
	if _, e = s.AuthorizeSuspend(ctx, cert, cp.ID, sc.SHA256()); e != nil {
		t.Fatal("authorize lineage suspension", e)
	}
	suspended := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: rebootTestHash("source exit"), ExitedAt: sc.IssuedAt}, CompletedAt: sc.IssuedAt}
	if _, _, e = s.CompleteSuspend(ctx, cert, suspended); e != nil {
		t.Fatal("complete lineage suspension", e)
	}
	cp, _, e = s.Resume(ctx, "operator", execProject, c.MachineID, "resume")
	if e != nil {
		t.Fatal("admit ordinary resume attempt", e)
	}
	cp = disposalRetireAttempt(t, s, db, ctx, cert, *cp.ResumeCommand, "retire")

	// Helper upgrade on the same boot: the node is qualified on the target lane
	// generation, which becomes its current Ready generation.
	multiGenerationQualify(t, es, db, ctx, cert, 11, strings.Repeat("4", 32), gold.TargetLane)
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := hostruntime.CheckpointTransitionPolicy{Version: 1, PolicyID: strings.Repeat("8", 32), Contract: hostruntime.CheckpointTransitionContract, SourceHelperSHA256: gold.SourceHelperSHA256, TargetHelperSHA256: gold.TargetHelperSHA256, AuditEvidenceSHA256: rebootTestHash("audit"), AllowCgroupRecreation: gold.AllowCgroupRecreation, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	ev := hostruntime.CheckpointTransitionEvidence{Version: 1, NodeID: c.NodeID, CheckpointID: cp.ID, ManifestSHA256: manifest.SHA256(), ExpectedOwnershipSHA256: checkpoint.OwnershipSHA256(*cp.RetryOwnership), SourceNodeGenerationSHA256: gold.SourceGenerationSHA256, TargetNodeGenerationSHA256: gold.TargetGenerationSHA256, PolicySHA256: p.SHA256(),
		Source: hostruntime.CheckpointTransitionEnvironment{Root: gold.SourceRoot, Qualification: gold.SourceLane, RootToLaneBindingSHA256: rebootTestHash("source binding"), ProvenanceSHA256: rebootTestHash("source provenance"), Compatibility: compat},
		Target: hostruntime.CheckpointTransitionEnvironment{Root: gold.TargetRoot, Qualification: gold.TargetLane, RootToLaneBindingSHA256: rebootTestHash("target binding"), ProvenanceSHA256: rebootTestHash("target provenance"), Compatibility: compat}}
	if e = hostruntime.ValidateCheckpointTransitionDiff(p, ev); e != nil {
		t.Fatal("lineage transition evidence", e)
	}
	if e = s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
		t.Fatal("transition policy", e)
	}
	prep, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, c.MachineID, "prep", p.PolicyID, target.ID, ev)
	if e != nil {
		t.Fatal("transition preparation", e)
	}
	if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); e != nil {
		t.Fatal("transition preparation acceptance", e)
	}
	r, _, e := admitTransitionTest(ctx, s, db, c.MachineID, "admit", prep.ID)
	if e != nil {
		t.Fatal("transition admission", e)
	}
	tc := r.Command
	if tc.NodeGeneration != gold.TargetGenerationSHA256 {
		t.Fatal("transition not admitted on the target lane generation")
	}

	// Delivery, exactly as testTransitionCollection drives it: the retired
	// predecessor's copy is disposed, the attempt is prepared, authorized and
	// completed, the successor suspends on the target generation, and the
	// source checkpoint is collected.
	var retirementID string
	if e = db.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_resume_retirements WHERE checkpoint_id=$1`, r.CheckpointID).Scan(&retirementID); e != nil {
		t.Fatal(e)
	}
	disposal, _, e := s.requestTransitionPredecessorDisposal(ctx, "admin", execProject, tc.MachineID, "old-copy", retirementID)
	if e != nil {
		t.Fatal("predecessor disposal", e)
	}
	dq, _, e := s.prepareTransitionPredecessorDisposal(ctx, cert, disposal.Command.OperationID, disposal.Command.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	dp := hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: disposal.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: rebootTestHash("disposal inventory"), PreparedAt: dq.IssuedAt, ExpiresAt: dq.ExpiresAt}
	if _, e = s.authorizeTransitionPredecessorDisposal(ctx, cert, hostruntime.TransitionPredecessorDisposalExecution{Command: disposal.Command, Preparation: dp}); e != nil {
		t.Fatal(e)
	}
	dr := hostruntime.TransitionPredecessorDisposalResult{Version: 1, Command: disposal.Command, Preparation: dp, QuarantineSHA256: disposal.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: disposal.Command.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
	if _, _, e = s.completeTransitionPredecessorDisposal(ctx, cert, dr); e != nil {
		t.Fatal("complete predecessor disposal", e)
	}
	q, _, e := s.prepareTransitionResume(ctx, cert, r.CheckpointID, tc.SHA256())
	if e != nil {
		t.Fatal("launch prepare", e)
	}
	lp := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: tc.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: rebootTestHash(ev.Target.Root), CurrentLaneSHA256: tc.NodeGeneration, PayloadInventorySHA256: rebootTestHash("payload inventory"), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	execution := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: lp}
	g, e := s.authorizeTransitionResume(ctx, cert, execution)
	if e != nil {
		t.Fatal("launch authorization", e)
	}
	status := runtimeReport(tc, "running", true).Status
	status.StartedAt = g.Payload.IssuedAt
	status.ProfileSHA256 = tc.CheckpointTransition.ProfileSHA256
	status.RuntimeProfile = &shape
	status.RuntimeProfileSHA256 = shape.SHA256()
	status.GuestBootID = tc.CheckpointTransition.Manifest.Source.GuestBootID
	status.Evidence.GuestBootID = status.GuestBootID
	launched := hostruntime.TransitionResumeResult{Version: 1, ExecutionSHA256: execution.SHA256(), Command: *tc.CheckpointTransition, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: tc.OperationID, CommandSHA256: tc.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: time.Now().UTC()}
	if _, _, e = s.completeTransitionResume(ctx, cert, launched); e != nil {
		t.Fatal("launch completion", e)
	}
	successor, _, e := s.Suspend(ctx, "admin", execProject, tc.MachineID, "successor")
	if e != nil {
		t.Fatal("successor suspend", e)
	}
	sd := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: successor.Discovery, RequestSHA256: successor.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: status.ProfileSHA256, GuestBootID: status.GuestBootID, ObservedAt: successor.Discovery.IssuedAt}
	if successor, _, e = s.CompleteCheckpointDiscovery(ctx, cert, sd); e != nil {
		t.Fatal("successor discovery", e)
	}
	ssc := *successor.SuspendCommand
	successorManifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: successor.ID, Source: ssc.ManifestSource(), Compatibility: compat, Resources: ssc.Resources, CreatedAt: ssc.IssuedAt, Artifacts: manifest.Artifacts}
	if _, e = s.AuthorizeSuspend(ctx, cert, successor.ID, ssc.SHA256()); e != nil {
		t.Fatal("successor authorization", e)
	}
	ssr := hostruntime.SuspendResult{Version: 1, Command: ssc, Manifest: successorManifest, SourceExit: checkpoint.ExitProof{Runtime: launched.Runtime, ReceiptSHA256: rebootTestHash("successor exit"), ExitedAt: time.Now().UTC()}, CompletedAt: time.Now().UTC()}
	if successor, _, e = s.CompleteSuspend(ctx, cert, ssr); e != nil {
		t.Fatal("successor receipt", e)
	}
	collect, _, e := s.requestTransitionCollect(ctx, "admin", execProject, r.CheckpointID, "collect")
	if e != nil {
		t.Fatal("collection admission", e)
	}
	ce, _, e := s.authorizeTransitionCollect(ctx, cert, collect.Command.OperationID, collect.Command.SHA256())
	if e != nil {
		t.Fatal("collection authorization", e)
	}
	owner := collect.Command.ExpectedOwnership
	owner.Phase = "transition_retired"
	owner.Revision++
	owner.PriorDisposals = collect.Command.PriorDisposals
	at := time.Now().UTC()
	result := hostruntime.TransitionCollectResult{Version: 1, Command: collect.Command, Collection: checkpoint.TransitionCollectionReceipt{Version: 3, Manifest: collect.Command.Resume.Command.Manifest, Ownership: owner, CollectedAt: at}, ArtifactsRemoved: true, BackingRemoved: true, CompletedAt: at}
	if !ce.AcceptsResult(result) {
		t.Fatal("collection receipt fixture")
	}
	if _, _, e = s.completeTransitionCollect(ctx, cert, result); e != nil {
		t.Fatal("collection completion", e)
	}
	return multiGenerationLineagePG{s: s, db: db, ctx: ctx, cert: cert, gold: gold, start: c, transition: r, successor: successor, owner: f}
}

type multiGenerationIncarnation struct{ operation, generation string }

func (l multiGenerationLineagePG) incarnations(t *testing.T) []multiGenerationIncarnation {
	t.Helper()
	rows, e := l.db.QueryContext(l.ctx, `SELECT operation_id,node_generation_sha256 FROM machine_incarnations WHERE machine_id=$1 AND node_id=$2 ORDER BY generation`, l.start.MachineID, l.start.NodeID)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []multiGenerationIncarnation
	for rows.Next() {
		var i multiGenerationIncarnation
		if e = rows.Scan(&i.operation, &i.generation); e != nil {
			t.Fatal(e)
		}
		out = append(out, i)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}

// graph is the version 2 reboot graph of the lineage's root qualified on one
// lane generation: a route for every incarnation (each command through the
// canonical decoder) and the manifest of each checkpoint whose manifest names
// that generation (a version 2 graph cannot carry any other, see below).
func (l multiGenerationLineagePG) graph(t *testing.T, qualified hostruntime.HostGeneration, allManifests bool) hostruntime.RecoveryGraph {
	t.Helper()
	gold := l.gold
	q := qualified
	fleet := gold.FleetProfile.Workspace
	g := hostruntime.RecoveryGraph{Version: 2, GenerationWorkspaceRole: hostruntime.RecoveryQualificationLane, QualifiedGeneration: &q, FleetProfileSHA256: gold.FleetProfileSHA256, FleetDirectory: hostruntime.RecoveryRootComponent{Path: fleet + "/fleet", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 3}, Mode: 0700}, FleetProfile: gold.FleetProfile, FleetLimits: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 8192}, Owners: []hostruntime.RecoveryOwnerProfile{l.owner}, RootDescriptorSHA256: l.root().SHA256(), Edges: []hostruntime.RecoveryGraphEdge{}}
	g.QualificationDirectories = []hostruntime.RecoveryRootComponent{gold.LaneDirectory, {Path: fleet + "/qualification/operations", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 21}, Mode: 0700}, {Path: fleet + "/qualification/runs", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 22}, Mode: 0700}}
	inode := uint64(100)
	add := func(n hostruntime.RecoveryGraphNode) {
		inode++
		n.OwnerOperationID = l.owner.OwnerOperationID
		n.Identity = hostruntime.ObjectIdentity{Device: 1, Inode: inode}
		n.Mode, n.Links, n.Size = 0600, 1, 512
		if n.ContentSHA256 == "" {
			n.ContentSHA256 = rebootTestHash(n.Path)
		}
		g.Nodes = append(g.Nodes, n)
	}
	tx, e := l.db.BeginTx(l.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	for _, i := range l.incarnations(t) {
		c, e := loadCommand(l.ctx, tx, l.start.NodeID, i.operation)
		if e != nil {
			t.Fatal("incarnation command", i.operation, e)
		}
		route := hostruntime.RecoveryFleetRoute{Version: 1, Owner: l.owner.OwnerOperationID, OperationID: i.operation, CommandSHA256: c.SHA256(), ProfileSHA256: gold.FleetProfileSHA256, RuntimeUID: l.owner.RuntimeUID, RuntimeGID: l.owner.RuntimeGID, NetworkMode: l.owner.NetworkMode, RuntimeProfile: l.owner.RuntimeProfile, RuntimeProfileSHA256: l.owner.RuntimeProfileSHA256}
		n := hostruntime.RecoveryGraphNode{Kind: "fleet", Route: &route, Path: "fleet/" + i.operation + ".json"}
		if i.operation == l.owner.OwnerOperationID {
			n.ContentSHA256 = l.owner.RouteSHA256
		}
		add(n)
	}
	rows, e := tx.QueryContext(l.ctx, `SELECT id,suspend_receipt FROM machine_checkpoints WHERE machine_id=$1 ORDER BY id`, l.start.MachineID)
	if e != nil {
		t.Fatal(e)
	}
	for rows.Next() {
		var id string
		var raw []byte
		var receipt hostruntime.SuspendResult
		if e = rows.Scan(&id, &raw); e != nil || json.Unmarshal(raw, &receipt) != nil {
			t.Fatal("checkpoint receipt", e)
		}
		manifest := receipt.Manifest
		if allManifests || manifest.Source.NodeGenerationSHA256 == rebootTestHash(qualified) {
			add(hostruntime.RecoveryGraphNode{Kind: "manifest", Path: "fleet/" + l.owner.OwnerOperationID + "/checkpoint-artifacts/" + id + "/manifest.json", Manifest: &manifest})
		}
	}
	rows.Close()
	sort.Slice(g.Nodes, func(i, j int) bool {
		a, b := g.Nodes[i], g.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	return g
}

func (l multiGenerationLineagePG) root() hostruntime.RecoveryRootDescriptor {
	return hostruntime.RecoveryRootDescriptor{Version: 1, AllowedParent: hostruntime.RecoveryRootComponent{Path: "/retained", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 1}, Mode: 0700}, Components: []hostruntime.RecoveryRootComponent{{Path: l.gold.FleetProfile.Workspace, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, Mode: 0700}}, FilesystemType: l.gold.SourceLane.FilesystemType}
}

// registration is the version 2 (qualification lane) registration of the
// root under one old lane generation, valid for the graph at the DTO layer.
func (l multiGenerationLineagePG) registration(t *testing.T, id string, old hostruntime.HostGeneration, g hostruntime.RecoveryGraph) RebootRegistration {
	t.Helper()
	current := old
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	current.WorkspaceInode = 30
	now := time.Now().UTC()
	r := hostruntime.RecoveryRootRegistration{Version: 2, GenerationWorkspaceRole: hostruntime.RecoveryQualificationLane, RegistrationID: id, NodeID: l.start.NodeID, OldGeneration: old, OldGenerationSHA256: rebootTestHash(old), CurrentGeneration: current, CurrentGenerationSHA256: rebootTestHash(current), Root: l.root(), RootDescriptorSHA256: l.root().SHA256(), GraphSHA256: g.SHA256(), IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	return RebootRegistration{Registration: r, Graph: g}
}

func (l multiGenerationLineagePG) registrations(t *testing.T) int {
	t.Helper()
	var n int
	if e := l.db.QueryRowContext(l.ctx, `SELECT count(*) FROM node_recovery_registrations`).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// TestMultiGenerationLineageFixtureIsRealCollectedTransition pins what the
// fixture is, from the control plane's own rows: the machine's incarnations on
// its node span exactly the two lane generations, each with an accepted
// qualification whose receipt is the exact preimage, and the transition is in
// the design's "collected" class (accepted result, completed collection,
// released target-copy debt, retired source checkpoint).
func TestMultiGenerationLineageFixtureIsRealCollectedTransition(t *testing.T) {
	l := newMultiGenerationLineagePG(t)
	got := l.incarnations(t)
	if len(got) != 3 || got[0].operation != l.start.OperationID || got[2].operation != l.transition.Command.OperationID {
		t.Fatal("lineage incarnations", got)
	}
	for i, want := range []string{l.gold.SourceGenerationSHA256, l.gold.SourceGenerationSHA256, l.gold.TargetGenerationSHA256} {
		if got[i].generation != want {
			t.Fatal("incarnation", i, "is not on its lane generation", got[i])
		}
	}
	for name, g := range map[string]hostruntime.HostGeneration{"source": l.gold.SourceLane, "target": l.gold.TargetLane} {
		raw, _ := json.Marshal(g)
		var n int
		if e := l.db.QueryRowContext(l.ctx, `SELECT count(*) FROM node_qualifications WHERE node_id=$1 AND generation_sha256=$2 AND accepted_at IS NOT NULL AND receipt->'host_generation'=$3::jsonb`, l.start.NodeID, rebootTestHash(g), string(raw)).Scan(&n); e != nil || n != 1 {
			t.Fatal(name, "lane generation has no exact accepted qualification", n, e)
		}
	}
	op := l.transition.Command.OperationID
	var collected bool
	if e := l.db.QueryRowContext(l.ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_transition_attempts WHERE operation_id=$1 AND result IS NOT NULL)
 AND (SELECT count(*) FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1 AND kind='collection' AND result IS NOT NULL)=1
 AND NOT EXISTS(SELECT 1 FROM checkpoint_transition_lifecycle WHERE resume_operation_id=$1 AND (result IS NULL OR kind IN('dead_exit','never_launched','ambiguous')))
 AND EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases r JOIN checkpoint_transition_lifecycle x ON x.operation_id=r.release_operation_id AND x.kind='collection' WHERE r.resume_operation_id=$1)
 AND EXISTS(SELECT 1 FROM machine_checkpoints WHERE id=$2 AND state='retired')
 AND EXISTS(SELECT 1 FROM machine_checkpoints WHERE id=$3 AND state='suspended')`, op, l.transition.CheckpointID, l.successor.ID).Scan(&collected); e != nil || !collected {
		t.Fatal("fixture transition is not in the collected class", e)
	}
	if l.successor.SuspendReceipt == nil || l.successor.SuspendReceipt.Manifest.Source.NodeGenerationSHA256 != l.gold.TargetGenerationSHA256 {
		t.Fatal("successor checkpoint not on the target lane generation")
	}
	assertIncarnationsQualified(t, l.db, l.ctx)
}

// TestRebootRegistrationRefusesMultiGenerationLineage pins today's
// single-generation refusal of a settled, collected transition at the real
// registration call site, for every way a single-generation registration can
// name the root. No case writes a registration row.
//
//   - Version 2 on the source lane generation, with the graph a version 2
//     graph can carry (the source checkpoint's manifest only): refused with
//     ErrConflict, first by the per-incarnation single-generation rule (B4):
//     the transition incarnation is on the target generation.
//   - Version 2 on the target lane generation: refused with ErrConflict,
//     first by B4: the machine's first incarnations are on the source
//     generation.
//   - Either version 2 graph naming both checkpoints is invalid at the DTO
//     layer (B1, RecoveryGraph.Valid binds every manifest to the qualified
//     generation): ErrInvalid.
//   - Version 1 on the source fleet-base (root) generation: refused with
//     ErrConflict (B2): the node never qualified a root generation.
//
// Both lane generations have an exact accepted qualification, and the
// held-owner scope query returns the machine under each, so neither the
// qualification check nor held-owner omission is what refuses. The version 2
// refusal is overdetermined: with B4 removed the per-command rule (B5)
// refuses, and with both removed the checkpoint-manifest closure refuses,
// because a version 2 graph cannot carry the other generation's checkpoint
// (B1). Accepting this lineage needs all of them changed (design steps 3-5).
func TestRebootRegistrationRefusesMultiGenerationLineage(t *testing.T) {
	l := newMultiGenerationLineagePG(t)
	for name, g := range map[string]hostruntime.HostGeneration{"source": l.gold.SourceLane, "target": l.gold.TargetLane} {
		var held int
		if e := l.db.QueryRowContext(l.ctx, `SELECT count(*) FROM machines m JOIN machine_reservations r ON r.machine_id=m.id WHERE r.node_id=$1 AND r.released_at IS NULL AND EXISTS(SELECT 1 FROM machine_incarnations i WHERE i.machine_id=m.id AND i.node_generation_sha256=$2)`, l.start.NodeID, rebootTestHash(g)).Scan(&held); e != nil || held != 1 {
			t.Fatal(name, "lane generation does not hold the lineage machine", held, e)
		}
	}
	cases := []struct {
		name      string
		old       hostruntime.HostGeneration
		qualified hostruntime.HostGeneration
		all       bool
		want      error
	}{
		{"v2-source-lane", l.gold.SourceLane, l.gold.SourceLane, false, ErrConflict},
		{"v2-target-lane", l.gold.TargetLane, l.gold.TargetLane, false, ErrConflict},
		{"v2-source-lane-both-manifests", l.gold.SourceLane, l.gold.SourceLane, true, ErrInvalid},
		{"v2-target-lane-both-manifests", l.gold.TargetLane, l.gold.TargetLane, true, ErrInvalid},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := l.graph(t, c.qualified, c.all)
			in := l.registration(t, strings.Repeat("abcd"[i:i+1], 32), c.old, g)
			if valid := g.Valid() && in.Registration.ValidFor(g); valid == c.all {
				t.Fatal("DTO validity of the single-generation graph", valid)
			}
			before := l.registrations(t)
			if e := l.s.RegisterRebootRoot(l.ctx, "admin", in); !errors.Is(e, c.want) {
				t.Fatal("multi-generation lineage registered or refused for another reason", e)
			}
			if l.registrations(t) != before {
				t.Fatal("refused registration wrote state")
			}
		})
	}
	t.Run("v1-source-root", func(t *testing.T) {
		g := l.graph(t, l.gold.SourceLane, false)
		g.Version = 1
		g.GenerationWorkspaceRole = ""
		g.QualifiedGeneration = nil
		g.QualificationDirectories = nil
		g.OldProfileSHA256, g.FleetProfileSHA256 = g.FleetProfileSHA256, ""
		var nodes []hostruntime.RecoveryGraphNode
		for _, n := range g.Nodes {
			if n.Manifest == nil {
				nodes = append(nodes, n)
			}
		}
		g.Nodes = nodes
		in := l.registration(t, strings.Repeat("e", 32), l.gold.SourceRoot, g)
		in.Registration.Version = 1
		in.Registration.GenerationWorkspaceRole = ""
		if !in.Registration.ValidFor(g) {
			t.Fatal("version 1 fleet-base registration fixture invalid")
		}
		before := l.registrations(t)
		if e := l.s.RegisterRebootRoot(l.ctx, "admin", in); !errors.Is(e, ErrConflict) {
			t.Fatal("fleet-base registration of the lineage root", e)
		}
		if l.registrations(t) != before {
			t.Fatal("refused registration wrote state")
		}
	})
}

// guardQuerier is the subset of *sql.DB and *sql.Tx the dynamic guard reads.
type guardQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// unqualifiedIncarnations lists machine incarnations whose node generation has
// no accepted qualification on their node: the state the design's step 3b
// generation_unqualified refusal will reject, and that no real path creates.
func unqualifiedIncarnations(t *testing.T, ctx context.Context, q guardQuerier) []string {
	t.Helper()
	rows, e := q.QueryContext(ctx, `SELECT i.operation_id FROM machine_incarnations i WHERE NOT EXISTS(SELECT 1 FROM node_qualifications q WHERE q.node_id=i.node_id AND q.generation_sha256=i.node_generation_sha256 AND q.accepted_at IS NOT NULL) ORDER BY i.operation_id`)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var op string
		if e = rows.Scan(&op); e != nil {
			t.Fatal(e)
		}
		out = append(out, op)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}

// assertIncarnationsQualified is the dynamic half of step 2 guard (b) (see
// TestEveryMachineIncarnationIsOnAQualifiedGeneration): after the real
// create, resume and transition admission paths, every incarnation is on a
// generation with an accepted qualification of its node.
func assertIncarnationsQualified(t *testing.T, db *sql.DB, ctx context.Context) {
	t.Helper()
	if bad := unqualifiedIncarnations(t, ctx, db); len(bad) != 0 {
		t.Fatal("machine incarnations on unqualified generations:", bad)
	}
}

// TestIncarnationQualificationCheckRefusesSeededRow is the seeded violation
// for the dynamic check: an incarnation emulated on an old-boot generation
// that the node never qualified (no real path reaches this state, which is
// why the row is emulated) is reported; the transaction is rolled back.
func TestIncarnationQualificationCheckRefusesSeededRow(t *testing.T) {
	l := newMultiGenerationLineagePG(t)
	assertIncarnationsQualified(t, l.db, l.ctx)
	tx, e := l.db.BeginTx(l.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	unqualified := l.gold.TargetLane
	unqualified.CgroupInode++
	op := strings.Repeat("6", 32)
	if _, e = tx.ExecContext(l.ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition','seeded-unqualified',decode(repeat('a',64),'hex'),jsonb_build_object('machine_id',$3::text))`, op, execProject, l.start.MachineID); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(l.ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,previous_operation_id) SELECT $1,machine_id,node_id,repeat('9',32),generation+1,1,$2,operation_id FROM machine_incarnations WHERE operation_id=$3`, op, rebootTestHash(unqualified), l.transition.Command.OperationID); e != nil {
		t.Fatal(e)
	}
	if bad := unqualifiedIncarnations(t, l.ctx, tx); len(bad) != 1 || bad[0] != op {
		t.Fatal("seeded unqualified incarnation not reported", bad)
	}
}
