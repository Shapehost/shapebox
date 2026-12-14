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
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func rebootTestHash(v any) string {
	raw, _ := json.Marshal(v)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func rebootCPFixture(t *testing.T, secondOwner ...bool) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, RebootRegistration) {
	t.Helper()
	return rebootCPFixtureWithNetwork(t, false, secondOwner...)
}

func rebootCPFixtureWithNetwork(t *testing.T, restricted bool, secondOwner ...bool) (*Store, *sql.DB, context.Context, *x509.Certificate, Command, RebootRegistration) {
	t.Helper()
	s, db, ctx, policy := admissionFixture(t)
	artifacts := hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("1", 64), Firecracker: strings.Repeat("2", 64), Jailer: strings.Repeat("3", 64), Kernel: strings.Repeat("4", 64), RootFS: strings.Repeat("5", 64), DataDisk: strings.Repeat("6", 64)}
	art := func(hash string) hostruntime.Artifact {
		return hostruntime.Artifact{Path: "/images/" + hash, SHA256: hash}
	}
	profile := hostruntime.Profile{Version: 1, Workspace: "/retained/runtime", UID: 61001, GID: 61001, Firecracker: art(artifacts.Firecracker), Jailer: art(artifacts.Jailer), Kernel: art(artifacts.Kernel), RootFS: art(artifacts.RootFS), DataDisk: art(artifacts.DataDisk)}
	old := hostruntime.HostGeneration{Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdee", MachineIDHash: strings.Repeat("a", 64), Architecture: "amd64", Kernel: "6.8", CPUIdentitySHA256: strings.Repeat("b", 64), HelperSHA256: artifacts.Helper, ProfileSHA256: rebootTestHash(profile), WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3, Artifacts: &artifacts, PreflightPolicySHA256: strings.Repeat("f", 64)}
	oldRaw, _ := json.Marshal(old)
	oldHash := rebootTestHash(old)
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Generation: `$2`, Receipt: `jsonb_set(q.receipt,'{host_generation}',$3::jsonb)`, Args: []any{oldHash, string(oldRaw)}})

	if _, e := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1 WHERE id='node-a'`, oldHash); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,'reboot')`, execProject); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator')`, execProject); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 20, VCPUs: 100, MemoryMiB: 100000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	template := admissionTemplate(t, s, ctx, policy)
	cert := deliveryCert(t, db, ctx, "node-a")
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	s = NewStoreWithSigner(db, signer)
	var c Command
	if restricted {
		c = restrictedWarmStart(t, s, db, ctx, cert, template)
	} else {
		c = execStoreMachine(t, s, ctx, cert, template, "initial")
	}
	root := hostruntime.RecoveryRootDescriptor{Version: 1, AllowedParent: hostruntime.RecoveryRootComponent{Path: "/retained", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 1}, Mode: 0700}, Components: []hostruntime.RecoveryRootComponent{{Path: profile.Workspace, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, Mode: 0700}}, FilesystemType: 3}
	derived := profile
	derived.Workspace = profile.Workspace + "/fleet/" + c.OperationID
	derived.UID = 65536
	derived.GID = 65536
	derived.PersistentNetworkMode = c.Template.EffectiveNetworkMode()
	owner := hostruntime.RecoveryOwnerProfile{Directory: hostruntime.RecoveryRootComponent{Path: derived.Workspace, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 4}, Mode: 0700}, OwnerOperationID: c.OperationID, ProjectID: execProject, MachineID: c.MachineID, RuntimeUID: 65536, RuntimeGID: 65536, NetworkMode: c.Template.EffectiveNetworkMode(), ProfileSHA256: rebootTestHash(derived), RouteSHA256: strings.Repeat("a", 64)}
	route := hostruntime.RecoveryFleetRoute{Version: 1, Owner: c.OperationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: rebootTestHash(profile), RuntimeUID: 65536, RuntimeGID: 65536, NetworkMode: c.Template.EffectiveNetworkMode()}
	graph := hostruntime.RecoveryGraph{Version: 1, RootDescriptorSHA256: root.SHA256(), OldProfileSHA256: rebootTestHash(profile), FleetProfile: profile, FleetLimits: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 8192}, FleetDirectory: hostruntime.RecoveryRootComponent{Path: profile.Workspace + "/fleet", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 3}, Mode: 0700}, Owners: []hostruntime.RecoveryOwnerProfile{owner}, Nodes: []hostruntime.RecoveryGraphNode{{Kind: "fleet", OwnerOperationID: c.OperationID, Route: &route, Path: "fleet/" + c.OperationID + ".json", Identity: hostruntime.ObjectIdentity{Device: 1, Inode: 5}, Mode: 0600, Links: 1, Size: 300, ContentSHA256: owner.RouteSHA256}}, Edges: []hostruntime.RecoveryGraphEdge{}}

	if len(secondOwner) > 0 && secondOwner[0] {
		second := execStoreMachine(t, s, ctx, cert, template, "second")
		d := derived
		d.Workspace = profile.Workspace + "/fleet/" + second.OperationID
		d.UID++
		d.GID++
		o := owner
		o.Directory.Path = d.Workspace
		o.Directory.Identity.Inode = 6
		o.OwnerOperationID = second.OperationID
		o.MachineID = second.MachineID
		o.RuntimeUID++
		o.RuntimeGID++
		o.ProfileSHA256 = rebootTestHash(d)
		o.RouteSHA256 = strings.Repeat("c", 64)
		route2 := route
		route2.Owner = second.OperationID
		route2.OperationID = second.OperationID
		route2.CommandSHA256 = second.SHA256()
		route2.RuntimeUID++
		route2.RuntimeGID++
		n := graph.Nodes[0]
		n.OwnerOperationID = second.OperationID
		n.Route = &route2
		n.Path = "fleet/" + second.OperationID + ".json"
		n.Identity.Inode = 7
		n.ContentSHA256 = o.RouteSHA256
		graph.Owners = append(graph.Owners, o)
		graph.Nodes = append(graph.Nodes, n)
		sort.Slice(graph.Owners, func(i, j int) bool { return graph.Owners[i].OwnerOperationID < graph.Owners[j].OwnerOperationID })
		sort.Slice(graph.Nodes, func(i, j int) bool { return graph.Nodes[i].OwnerOperationID < graph.Nodes[j].OwnerOperationID })
	}
	current := old
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	current.WorkspaceInode = 10
	now := time.Now().UTC()
	registration := hostruntime.RecoveryRootRegistration{Version: 1, RegistrationID: strings.Repeat("b", 32), NodeID: c.NodeID, OldGeneration: old, CurrentGeneration: current, OldGenerationSHA256: oldHash, CurrentGenerationSHA256: rebootTestHash(current), Root: root, RootDescriptorSHA256: root.SHA256(), GraphSHA256: graph.SHA256(), IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	if !registration.ValidFor(graph) {
		t.Fatal("invalid reboot registration fixture")
	}
	return s, db, ctx, cert, c, RebootRegistration{Registration: registration, Graph: graph}
}
func TestRebootRetirementRegistrationFenceComputeOnly(t *testing.T) {
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	if e := s.RegisterRebootRoot(ctx, "operator", input); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("project operator registered node root", e)
	}
	if e := s.RegisterRebootRoot(ctx, "admin", input); e != nil {
		t.Fatal("register", e)
	}
	if _, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, input.Registration.RegistrationID, "retire", true); !errors.Is(e, ErrConflict) {
		t.Fatal("unconfirmed root admitted", e)
	}
	r := input.Registration
	observed := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: r.CurrentGeneration, SHA256: r.CurrentGenerationSHA256}
	if e := s.ConfirmRebootRoot(ctx, cert, r.RegistrationID, r.SHA256(), observed); e != nil {
		t.Fatal("confirm", e)
	}
	command, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, r.RegistrationID, "retire", true)
	if e != nil {
		t.Fatal("fence", e)
	}
	replay, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, r.RegistrationID, "retire", true)
	if e != nil || replay.SHA256For(input.Graph) != command.SHA256For(input.Graph) {
		t.Fatal("unstable admission", e)
	}
	var desired, observedState string
	if e = db.QueryRowContext(ctx, `SELECT desired_state,observed_state FROM machines WHERE id=$1`, start.MachineID).Scan(&desired, &observedState); e != nil || desired != "reboot_fenced" || observedState != "reboot_fenced" {
		t.Fatal("fenced machine state", desired, observedState, e)
	}
	if _, e := s.AuthorizeStart(ctx, cert, start.OperationID, start.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("ordinary grant after fence", e)
	}
	if _, _, e := s.AdmitExec(ctx, "operator", execProject, start.MachineID, "post-fence", execInput()); e == nil {
		t.Fatal("exec admitted")
	}
	authority, e := s.AuthorizeRebootRetirement(ctx, cert, command.OperationID)
	if e != nil || authority.Command.SHA256For(authority.Graph) != command.SHA256For(input.Graph) {
		t.Fatal("authorize", e)
	}
	var before []byte
	if e = db.QueryRowContext(ctx, `SELECT to_jsonb(r)::text FROM machine_reservations r WHERE machine_id=$1`, start.MachineID).Scan(&before); e != nil {
		t.Fatal(e)
	}
	result := hostruntime.RebootRetirementResult{Version: command.Version, CommandSHA256: command.SHA256For(input.Graph), RetirementJournalSHA256: command.RetirementJournalSHA256For(input.Graph), CurrentGeneration: r.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
	wrong := result
	wrong.CommandSHA256 = strings.Repeat("0", 64)
	if e = s.CompleteRebootRetirement(ctx, cert, command.OperationID, wrong); !errors.Is(e, ErrConflict) {
		t.Fatal("foreign receipt", e)
	}
	if e = s.CompleteRebootRetirement(ctx, cert, command.OperationID, result); e != nil {
		t.Fatal("complete", e)
	}
	if e = s.CompleteRebootRetirement(ctx, cert, command.OperationID, result); e != nil {
		t.Fatal("exact replay", e)
	}
	if e = db.QueryRowContext(ctx, `SELECT desired_state,observed_state FROM machines WHERE id=$1`, start.MachineID).Scan(&desired, &observedState); e != nil || desired != "reboot_fenced" || observedState != "reboot_retired" {
		t.Fatal("retired machine state", desired, observedState, e)
	}
	var compute, logical, disk bool
	var stored []byte
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL,released_at IS NOT NULL,disk_released_at IS NOT NULL,reboot_compute_release_receipt FROM machine_reservations WHERE machine_id=$1`, start.MachineID).Scan(&compute, &logical, &disk, &stored); e != nil {
		t.Fatal(e)
	}
	if !compute || logical || disk || len(stored) == 0 {
		t.Fatal("wrong reservation delta")
	}
	var after []byte
	if e = db.QueryRowContext(ctx, `SELECT (to_jsonb(r)-'compute_released_at'-'reboot_compute_release_receipt')::text FROM machine_reservations r WHERE machine_id=$1`, start.MachineID).Scan(&after); e != nil {
		t.Fatal(e)
	}
	var original, current map[string]any
	if json.Unmarshal(before, &original) != nil || json.Unmarshal(after, &current) != nil {
		t.Fatal("reservation JSON")
	}
	delete(original, "compute_released_at")
	delete(original, "reboot_compute_release_receipt")
	if rebootTestHash(original) != rebootTestHash(current) {
		t.Fatal("noncompute reservation changed")
	}

	// A completed owner may change only its compute bit in the registered closure.
	// This is required before admitting another owner from the same retained root.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	registered, initialClosure, e := loadRebootRegistration(ctx, tx, r.RegistrationID)
	if e != nil {
		t.Fatal(e)
	}
	progressed, e := validateRebootOwnership(ctx, tx, r, input.Graph)
	if e != nil {
		t.Fatal(e)
	}
	if e = validateRebootClosureProgress(ctx, tx, registered, initialClosure, progressed); e != nil {
		t.Fatal("receipt-proven closure progress", e)
	}
	progressed.Reservations[0].DiskMiB++
	if e = validateRebootClosureProgress(ctx, tx, registered, initialClosure, progressed); !errors.Is(e, ErrConflict) {
		t.Fatal("disk mutation accepted", e)
	}
	progressed.Reservations[0].DiskMiB--
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations SET reboot_compute_release_receipt=NULL WHERE machine_id=$1`, start.MachineID); e != nil {
		t.Fatal(e)
	}
	if e = validateRebootClosureProgress(ctx, tx, registered, initialClosure, progressed); !errors.Is(e, ErrConflict) {
		t.Fatal("unproven compute release accepted", e)
	}
}

func TestRebootRetirementSharedRootSequentialComputeRelease(t *testing.T) {
	s, db, ctx, cert, _, input := rebootCPFixture(t, true)
	if e := s.RegisterRebootRoot(ctx, "admin", input); e != nil {
		t.Fatal(e)
	}
	r := input.Registration
	observation := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: r.CurrentGeneration, SHA256: r.CurrentGenerationSHA256}
	if e := s.ConfirmRebootRoot(ctx, cert, r.RegistrationID, r.SHA256(), observation); e != nil {
		t.Fatal(e)
	}
	var epoch int64
	for _, owner := range input.Graph.Owners {
		command, e := s.AdmitRebootRetirement(ctx, "operator", execProject, owner.MachineID, r.RegistrationID, owner.MachineID, true)
		if e != nil {
			t.Fatal("sequential owner admission", e)
		}
		if command.FenceEpoch <= epoch {
			t.Fatal("nonmonotonic fence")
		}
		epoch = command.FenceEpoch
		result := hostruntime.RebootRetirementResult{Version: command.Version, CommandSHA256: command.SHA256For(input.Graph), RetirementJournalSHA256: command.RetirementJournalSHA256For(input.Graph), CurrentGeneration: r.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
		if e = s.CompleteRebootRetirement(ctx, cert, command.OperationID, result); e != nil {
			t.Fatal(e)
		}
	}
	var count int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations WHERE project_id=$1 AND compute_released_at IS NOT NULL AND reboot_compute_release_receipt IS NOT NULL AND released_at IS NULL AND disk_released_at IS NULL`, execProject).Scan(&count); e != nil || count != 2 {
		t.Fatal("two compute releases preserving holds", count, e)
	}
}

func TestRebootRegistrationRefusesUnresolvedPrivateExec(t *testing.T) {
	s, _, ctx, _, start, input := rebootCPFixture(t)
	if _, _, e := s.AdmitExec(ctx, "operator", execProject, start.MachineID, "unresolved", execInput()); e != nil {
		t.Fatal(e)
	}
	if e := s.RegisterRebootRoot(ctx, "admin", input); !errors.Is(e, ErrConflict) {
		t.Fatal("pending private exec registered", e)
	}
}

func TestRebootRetirementSecondBootSupersedesPendingAuthority(t *testing.T) {
	t.Run("second-boot", func(t *testing.T) { rebootCPSupersessionFixture(t, false) })
	t.Run("expired-same-boot", func(t *testing.T) { rebootCPSupersessionFixture(t, true) })
}
func rebootCPSupersessionFixture(t *testing.T, expired bool) {
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	if expired {
		input.Registration.ExpiresAt = time.Now().UTC().Add(3 * time.Second)
	}
	confirm := func(in RebootRegistration) {
		t.Helper()
		if e := s.RegisterRebootRoot(ctx, "admin", in); e != nil {
			t.Fatal(e)
		}
		r := in.Registration
		if e := s.ConfirmRebootRoot(ctx, cert, r.RegistrationID, r.SHA256(), hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: r.CurrentGeneration, SHA256: r.CurrentGenerationSHA256}); e != nil {
			t.Fatal(e)
		}
	}
	confirm(input)
	prior, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, input.Registration.RegistrationID, "prior", true)
	if e != nil {
		t.Fatal(e)
	}
	if expired {
		time.Sleep(time.Until(input.Registration.ExpiresAt) + time.Millisecond)
	}
	next := input
	next.Registration.RegistrationID = strings.Repeat("c", 32)
	if !expired {
		next.Registration.CurrentGeneration.BootID = "21234567-89ab-cdef-0123-456789abcdef"
	}
	next.Registration.CurrentGenerationSHA256 = rebootTestHash(next.Registration.CurrentGeneration)
	next.Registration.IssuedAt = time.Now().UTC()
	next.Registration.ExpiresAt = next.Registration.IssuedAt.Add(10 * time.Minute)
	confirm(next)
	replacement, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, next.Registration.RegistrationID, "replacement", true)
	if e != nil || !replacement.Supersedes(prior, input.Graph) {
		t.Fatal("second boot replacement", e)
	}
	if _, e = s.AuthorizeRebootRetirement(ctx, cert, prior.OperationID); e == nil {
		t.Fatal("superseded grant minted")
	}
	if _, e = s.AuthorizeRebootPreparation(ctx, cert, prior.OperationID); e == nil {
		t.Fatal("superseded preparation grant minted")
	}
	nowReady := time.Now().UTC()
	stalePrepared := hostruntime.RebootPreparation{Version: 1, Nonce: strings.Repeat("1", 32), OperationID: prior.OperationID, CommandSHA256: prior.SHA256For(input.Graph), GraphSHA256: input.Graph.SHA256(), CurrentGenerationSHA256: prior.Registration.CurrentGenerationSHA256, ReadyAt: nowReady, ExpiresAt: nowReady.Add(time.Second)}
	if _, e = s.AuthorizePreparedReboot(ctx, cert, stalePrepared); e == nil {
		t.Fatal("superseded prepared mutation grant minted")
	}

	oldResult := hostruntime.RebootRetirementResult{Version: prior.Version, CommandSHA256: prior.SHA256For(input.Graph), RetirementJournalSHA256: prior.RetirementJournalSHA256For(input.Graph), CurrentGeneration: prior.Registration.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
	if e = s.CompleteRebootRetirement(ctx, cert, prior.OperationID, oldResult); e == nil {
		t.Fatal("superseded receipt accepted")
	}
	result := hostruntime.RebootRetirementResult{Version: replacement.Version, CommandSHA256: replacement.SHA256For(input.Graph), RetirementJournalSHA256: replacement.RetirementJournalSHA256For(input.Graph), CurrentGeneration: replacement.Registration.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
	if e = s.CompleteRebootRetirement(ctx, cert, replacement.OperationID, result); e != nil {
		t.Fatal(e)
	}
	var total, current int
	if e = db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE superseded_at IS NULL) FROM machine_reboot_retirements WHERE machine_id=$1`, start.MachineID).Scan(&total, &current); e != nil || total != 2 || current != 1 {
		t.Fatal("append-only authority history", total, current, e)
	}
}

func TestRebootRetirementHistoricalReceiptAfterExpiryWithoutSigner(t *testing.T) {
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	input.Registration.ExpiresAt = time.Now().UTC().Add(3 * time.Second)
	r := input.Registration
	if e := s.RegisterRebootRoot(ctx, "admin", input); e != nil {
		t.Fatal(e)
	}
	observation := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: r.CurrentGeneration, SHA256: r.CurrentGenerationSHA256}
	if e := s.ConfirmRebootRoot(ctx, cert, r.RegistrationID, r.SHA256(), observation); e != nil {
		t.Fatal(e)
	}
	command, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, r.RegistrationID, "receipt", true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.RebootRetirementReceipt(ctx, cert, command.OperationID); !errors.Is(e, ErrConflict) {
		t.Fatal("pending operation returned receipt", e)
	}
	result := hostruntime.RebootRetirementResult{Version: command.Version, CommandSHA256: command.SHA256For(input.Graph), RetirementJournalSHA256: command.RetirementJournalSHA256For(input.Graph), CurrentGeneration: r.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
	if e = s.CompleteRebootRetirement(ctx, cert, command.OperationID, result); e != nil {
		t.Fatal(e)
	}
	snapshot := func() string {
		t.Helper()
		var raw string
		if e := db.QueryRowContext(ctx, `SELECT jsonb_build_object('retirement',to_jsonb(t),'reservation',to_jsonb(r),'machine',to_jsonb(m),'epoch',to_jsonb(e),'registration',to_jsonb(g))::text FROM machine_reboot_retirements t JOIN machine_reservations r ON r.machine_id=t.machine_id JOIN machines m ON m.id=t.machine_id JOIN node_recovery_epochs e ON e.node_id=t.node_id JOIN node_recovery_registrations g ON g.id=t.registration_id WHERE t.operation_id=$1`, command.OperationID).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		return raw
	}
	before := snapshot()
	time.Sleep(time.Until(r.ExpiresAt) + time.Millisecond)
	withoutSigner := NewStoreWithSigner(db, nil)
	if _, e = withoutSigner.RebootRetirementReceipt(ctx, nil, command.OperationID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unauthenticated receipt read", e)
	}
	receipt, e := withoutSigner.RebootRetirementReceipt(ctx, cert, command.OperationID)
	if e != nil || !receipt.Valid() || rebootTestHash(receipt.Result) != rebootTestHash(result) {
		t.Fatal("expired historical retrieval", e)
	}
	if before != snapshot() {
		t.Fatal("receipt retrieval mutated recovery state")
	}
	if _, e = s.AuthorizeRebootRetirement(ctx, cert, command.OperationID); e == nil {
		t.Fatal("expired execution authority minted")
	}
}
