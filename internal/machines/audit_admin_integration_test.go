//go:build integration

package machines

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// wantAdmin requires the one admission-side event of action on target to be
// the platform administrator's (design §2.2), and returns it.
func wantAdmin(t *testing.T, ev auditRow, outcome string) auditRow {
	t.Helper()
	if !ev.Admin || ev.Outcome != outcome || ev.Reason != "" {
		t.Fatalf("administrator event: %+v", ev)
	}
	return ev
}

// SEC-07: a typed maintenance-mode transition records the administrator,
// both modes and the transition's sequence. Refusals, conflicts and the
// exact retry record nothing; with the head held nothing commits and the
// retry applies once.
func TestAuditNodeMaintenanceTransition(t *testing.T) {
	s, db, ctx, _, _, _ := execStoreFixture(t)
	toDraining := NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeDraining}
	transitions := func() int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_maintenance_transitions WHERE node_id='node-a'`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	// The fixture's capacity configuration already recorded its own rows.
	history := transitions()
	before := auditCount(t, ctx, db)
	if _, e := s.SetNodeMaintenanceMode(ctx, "operator", "node-a", toDraining); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator transition", e)
	}
	if _, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{NodeModeCordoned, NodeModeDraining}); !errors.Is(e, ErrConflict) {
		t.Fatal("stale origin", e)
	}
	unchanged(t, ctx, db, before, "a refused maintenance transition")
	e := withHeldHead(t, ctx, db, func() error {
		_, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", toDraining)
		return e
	})
	if !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("held head", e)
	}
	var maintenance bool
	if e = db.QueryRowContext(ctx, `SELECT maintenance FROM node_capacities WHERE node_id='node-a'`).Scan(&maintenance); e != nil || maintenance || transitions() != history {
		t.Fatal("held head changed the node", maintenance, e)
	}
	unchanged(t, ctx, db, before, "a transition under a held head")

	applied, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", toDraining)
	if e != nil || applied.Replayed {
		t.Fatal(applied, e)
	}
	ev := wantAdmin(t, wantAudit(t, ctx, db, "node.maintenance.set", "admin", "", "node-a", ""), "succeeded")
	if detail(ev, "from_mode") != "active" || detail(ev, "to_mode") != "draining" || detail(ev, "sequence") != strconv.FormatInt(applied.Sequence, 10) || applied.Sequence != int64(history+1) || len(ev.Details) != 3 || ev.Operation != "" {
		t.Fatal("maintenance event", ev)
	}
	before = auditCount(t, ctx, db)
	if again, e := s.SetNodeMaintenanceMode(ctx, "admin", "node-a", toDraining); e != nil || !again.Replayed {
		t.Fatal("exact retry", again, e)
	}
	unchanged(t, ctx, db, before, "an exact maintenance retry")
	if _, e = s.SetNodeMaintenanceMode(ctx, "admin", "node-a", NodeMaintenanceTransition{NodeModeDraining, NodeModeCordoned}); e != nil {
		t.Fatal(e)
	}
	got := auditEvents(t, ctx, db, "node.maintenance.set", "node-a")
	if len(got) != 2 || detail(got[1], "from_mode") != "draining" || detail(got[1], "to_mode") != "cordoned" || detail(got[1], "sequence") != strconv.FormatInt(applied.Sequence+1, 10) {
		t.Fatal("second transition", got)
	}
}

// SEC-07: a recovery root registration records the administrator, the
// registration and its graph, targeting the node; the project writer's
// retirement records its fence; a collection repair window records the
// administrator, linked to the collection operation. Refusals and replays
// record nothing.
func TestAuditRebootRegistrationRetirementAndRepair(t *testing.T) {
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	f := &rebootCollectionCP{s: s, db: db, ctx: ctx, cert: cert, start: start, input: input}
	r := f.input.Registration
	before := auditCount(t, ctx, db)
	if e := s.RegisterRebootRoot(ctx, "operator", f.input); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator registered a root", e)
	}
	if e := withHeldHead(t, ctx, db, func() error { return s.RegisterRebootRoot(ctx, "admin", f.input) }); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("held head registration", e)
	}
	var stored int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_recovery_registrations WHERE id=$1`, r.RegistrationID).Scan(&stored); e != nil || stored != 0 {
		t.Fatal("held head stored the registration", stored, e)
	}
	unchanged(t, ctx, db, before, "a refused registration")
	f.register(t, f.input)
	ev := wantAdmin(t, wantAudit(t, ctx, db, "reboot.root.register", "admin", "", r.NodeID, ""), "succeeded")
	if detail(ev, "registration_id") != r.RegistrationID || detail(ev, "registration_sha256") != r.SHA256() || detail(ev, "graph_sha256") != f.input.Graph.SHA256() || len(ev.Details) != 3 {
		t.Fatal("registration event", ev)
	}
	before = auditCount(t, ctx, db)
	if e := s.RegisterRebootRoot(ctx, "admin", f.input); e != nil {
		t.Fatal("registration replay", e)
	}
	unchanged(t, ctx, db, before, "a registration replay")

	machine := f.start.MachineID
	if _, e := s.AdmitRebootRetirement(ctx, "viewer", execProject, machine, r.RegistrationID, "retire", true); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer retirement", e)
	}
	if e := withHeldHead(t, ctx, db, func() error {
		_, e := s.AdmitRebootRetirement(ctx, "operator", execProject, machine, r.RegistrationID, "retire", true)
		return e
	}); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("held head retirement", e)
	}
	var state string
	if e := db.QueryRowContext(ctx, `SELECT desired_state FROM machines WHERE id=$1`, machine).Scan(&state); e != nil || state == "reboot_fenced" {
		t.Fatal("held head fenced the machine", state, e)
	}
	unchanged(t, ctx, db, before, "a refused retirement")
	retired, e := s.AdmitRebootRetirement(ctx, "operator", execProject, machine, r.RegistrationID, "retire", true)
	if e != nil {
		t.Fatal(e)
	}
	ev = wantAudit(t, ctx, db, "reboot.retire", "operator", execProject, machine, retired.OperationID)
	if ev.Admin || ev.Outcome != "accepted" || detail(ev, "registration_id") != r.RegistrationID || detail(ev, "fence_epoch") != "1" || retired.FenceEpoch != 1 || len(ev.Details) != 2 {
		t.Fatal("retirement event", ev)
	}
	before = auditCount(t, ctx, db)
	if _, e = s.AdmitRebootRetirement(ctx, "operator", execProject, machine, r.RegistrationID, "retire", true); e != nil {
		t.Fatal("retirement replay", e)
	}
	unchanged(t, ctx, db, before, "a retirement replay")
	result := hostruntime.RebootRetirementResult{Version: retired.Version, CommandSHA256: retired.SHA256For(f.input.Graph), RetirementJournalSHA256: retired.RetirementJournalSHA256For(f.input.Graph), CurrentGeneration: r.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
	if e = s.CompleteRebootRetirement(ctx, f.cert, retired.OperationID, result); e != nil {
		t.Fatal("complete retirement", e)
	}

	next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
	collection, e := s.AdmitRebootCollection(ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true)
	if e != nil {
		t.Fatal(e)
	}
	before = auditCount(t, ctx, db)
	if _, e = s.AdmitRebootCollectionRepair(ctx, "operator", collection.OperationID, 1); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("operator repair", e)
	}
	if _, e = s.AdmitRebootCollectionRepair(ctx, "admin", collection.OperationID, 2); !errors.Is(e, ErrConflict) {
		t.Fatal("skipped generation", e)
	}
	if e = withHeldHead(t, ctx, db, func() error {
		_, e := s.AdmitRebootCollectionRepair(ctx, "admin", collection.OperationID, 1)
		return e
	}); !errors.Is(e, audit.ErrHeadBusy) {
		t.Fatal("held head repair", e)
	}
	unchanged(t, ctx, db, before, "a refused repair")
	repair, e := s.AdmitRebootCollectionRepair(ctx, "admin", collection.OperationID, 1)
	if e != nil {
		t.Fatal(e)
	}
	got := userEvents(auditEvents(t, ctx, db, "reboot.collect.repair", machine))
	if len(got) != 1 || got[0].ActorID != "admin" || got[0].Project != execProject || got[0].Operation != collection.OperationID {
		t.Fatal("repair event", got)
	}
	ev = wantAdmin(t, got[0], "accepted")
	if detail(ev, "generation") != "1" || detail(ev, "repair_sha256") != repair.SHA256() || len(ev.Details) != 2 {
		t.Fatal("repair event details", ev)
	}
	before = auditCount(t, ctx, db)
	if _, e = s.AdmitRebootCollectionRepair(ctx, "admin", collection.OperationID, 1); e != nil {
		t.Fatal("repair replay", e)
	}
	unchanged(t, ctx, db, before, "a repair replay")
	auditChainVerifies(t, ctx, db)
}

// SEC-07: a retirement that supersedes a pending one on a later boot names
// the retirement it replaced.
func TestAuditRebootRetirementNamesSupersededRetirement(t *testing.T) {
	s, db, ctx, cert, start, input := rebootCPFixture(t)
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
	next := input
	next.Registration.RegistrationID = strings.Repeat("c", 32)
	next.Registration.CurrentGeneration.BootID = "21234567-89ab-cdef-0123-456789abcdef"
	next.Registration.CurrentGenerationSHA256 = rebootTestHash(next.Registration.CurrentGeneration)
	next.Registration.IssuedAt = time.Now().UTC()
	next.Registration.ExpiresAt = next.Registration.IssuedAt.Add(10 * time.Minute)
	confirm(next)
	replacement, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, next.Registration.RegistrationID, "replacement", true)
	if e != nil {
		t.Fatal(e)
	}
	got := auditEvents(t, ctx, db, "reboot.retire", start.MachineID)
	if len(got) != 2 || got[0].Operation != prior.OperationID || detail(got[0], "superseded_operation_id") != "" || got[1].Operation != replacement.OperationID || detail(got[1], "superseded_operation_id") != prior.OperationID || detail(got[1], "registration_id") != next.Registration.RegistrationID || detail(got[1], "fence_epoch") != "2" {
		t.Fatal("superseding retirement", got)
	}
	if got := auditEvents(t, ctx, db, "reboot.root.register", input.Registration.NodeID); len(got) != 2 {
		t.Fatal("registrations", got)
	}
	auditChainVerifies(t, ctx, db)
}

// SEC-07: a transition preparation records the administrator's attestation
// of the evidence; an ownership observation records each signed grant it
// issues, naming the resume operation. Refusals and the keyed replay record
// nothing, and a grant whose event cannot be written is not returned.
func TestAuditCheckpointTransitionPrepareAndObserve(t *testing.T) {
	t.Run("prepare", func(t *testing.T) {
		s, db, ctx, _, c, p, ev, artifact := transitionPreparationFixture(t)
		if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "approve", p); e != nil {
			t.Fatal(e)
		}
		before := auditCount(t, ctx, db)
		var prepared int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_preparations`).Scan(&prepared); e != nil {
			t.Fatal(e)
		}
		if _, _, e := s.PrepareCheckpointTransition(ctx, "operator", execProject, c.MachineID, "prepare", p.PolicyID, artifact, ev); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("operator preparation", e)
		}
		if e := withHeldHead(t, ctx, db, func() error {
			_, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, c.MachineID, "prepare", p.PolicyID, artifact, ev)
			return e
		}); !errors.Is(e, audit.ErrHeadBusy) {
			t.Fatal("held head preparation", e)
		}
		var stored int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_preparations`).Scan(&stored); e != nil || stored != prepared {
			t.Fatal("held head stored a preparation", stored, e)
		}
		unchanged(t, ctx, db, before, "a refused preparation")
		r, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, c.MachineID, "prepare", p.PolicyID, artifact, ev)
		if e != nil {
			t.Fatal(e)
		}
		got := wantAdmin(t, wantAudit(t, ctx, db, "checkpoint.transition.prepare", "admin", execProject, c.MachineID, ""), "succeeded")
		if got.Operation != "" || detail(got, "preparation_id") != r.ID || detail(got, "checkpoint_id") != ev.CheckpointID || detail(got, "policy_id") != p.PolicyID || detail(got, "artifact_policy_id") != artifact || detail(got, "evidence_sha256") != ev.SHA256() || len(got.Details) != 5 {
			t.Fatal("preparation event", got)
		}
		before = auditCount(t, ctx, db)
		if _, replay, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, c.MachineID, "prepare", p.PolicyID, artifact, ev); e != nil || !replay {
			t.Fatal("preparation replay", e)
		}
		unchanged(t, ctx, db, before, "a preparation replay")
	})
	t.Run("observe", func(t *testing.T) {
		s, db, ctx, r := launchedTransition(t)
		machine := r.Command.MachineID
		before := auditCount(t, ctx, db)
		if _, _, e := s.RequestCheckpointTransitionOwnershipObservation(ctx, "operator", execProject, r.CheckpointID); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("operator observation", e)
		}
		var q hostruntime.TransitionOwnershipObservationRequest
		var grant executiongrant.Grant
		e := withHeldHead(t, ctx, db, func() error {
			var e error
			q, grant, e = s.RequestCheckpointTransitionOwnershipObservation(ctx, "admin", execProject, r.CheckpointID)
			return e
		})
		// A grant whose event cannot be written is never returned: neither
		// the challenge nor the signature leaves the store.
		if !errors.Is(e, audit.ErrHeadBusy) || q.ChallengeID != "" || grant.Signature != "" {
			t.Fatal("held head observation", q.ChallengeID, grant.Signature != "", e)
		}
		var stored int
		if e = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_owner_observations WHERE resume_operation_id=$1`, r.Command.OperationID).Scan(&stored); e != nil || stored != 0 {
			t.Fatal("held head stored a challenge", stored, e)
		}
		unchanged(t, ctx, db, before, "a refused observation")
		first, _, e := s.RequestCheckpointTransitionOwnershipObservation(ctx, "admin", execProject, r.CheckpointID)
		if e != nil {
			t.Fatal(e)
		}
		second, _, e := s.RequestCheckpointTransitionOwnershipObservation(ctx, "admin", execProject, r.CheckpointID)
		if e != nil {
			t.Fatal(e)
		}
		got := userEvents(auditEvents(t, ctx, db, "checkpoint.transition.observe", machine))
		if len(got) != 2 {
			t.Fatal("observation events", got)
		}
		for i, challenge := range []string{first.ChallengeID, second.ChallengeID} {
			ev := wantAdmin(t, got[i], "accepted")
			if ev.ActorID != "admin" || ev.Project != execProject || ev.Operation != r.Command.OperationID || detail(ev, "checkpoint_id") != r.CheckpointID || detail(ev, "challenge_id") != challenge || len(ev.Details) != 2 {
				t.Fatal("observation event", i, ev)
			}
		}
		auditChainVerifies(t, ctx, db)
	})
}
