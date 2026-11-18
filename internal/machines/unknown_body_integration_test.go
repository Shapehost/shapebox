//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
)

// Finding F1 for ids named in a request body: a record that belongs to another
// project answers exactly like an unknown id (ErrUnauthorized), before any
// answer that depends on the record's state.

func TestTransitionAdmissionForeignPreparationAnswersLikeUnknown(t *testing.T) {
	s, db, ctx, _, old, p, ev, artifact := transitionPreparationFixture(t)
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
		t.Fatal(e)
	}
	prep, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
	if e != nil {
		t.Fatal(e)
	}
	// The machine is suspended and the preparation unaccepted, so an own
	// preparation is a state conflict once ownership is settled.
	if _, _, e = s.AdmitCheckpointTransition(ctx, "operator", execProject, old.MachineID, "own", prep.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("own unaccepted preparation", e)
	}
	unknown := strings.Repeat("c", 32)
	if _, _, e = s.AdmitCheckpointTransition(ctx, "operator", execProject, old.MachineID, "unknown", unknown); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("unknown preparation", e)
	}
	// Re-home the preparation to another project. Preparations are
	// immutable, so the test lifts its own schema's triggers for the move.
	for _, q := range []string{
		`INSERT INTO projects(id,name) VALUES('foreign-transition','Foreign')`,
		`ALTER TABLE checkpoint_transition_preparations DISABLE TRIGGER USER`,
		`UPDATE checkpoint_transition_preparations SET project_id='foreign-transition' WHERE id='` + prep.ID + `'`,
		`ALTER TABLE checkpoint_transition_preparations ENABLE TRIGGER USER`,
	} {
		if _, e = db.ExecContext(ctx, q); e != nil {
			t.Fatal(q, e)
		}
	}
	if _, _, e = s.AdmitCheckpointTransition(ctx, "operator", execProject, old.MachineID, "foreign", prep.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("foreign preparation must answer like an unknown one", e)
	}
}

func TestRebootAdmissionForeignRegistrationAnswersLikeUnknown(t *testing.T) {
	s, db, ctx, _, start, input := rebootCPFixture(t)
	if e := s.RegisterRebootRoot(ctx, "admin", input); e != nil {
		t.Fatal("register", e)
	}
	for _, q := range []string{
		`INSERT INTO projects(id,name) VALUES('foreign-reboot','Foreign')`,
		`INSERT INTO auth_users(id,email,password_hash) VALUES('outsider','outsider@example.test','unused')`,
		`INSERT INTO project_memberships(project_id,user_id,role) VALUES('foreign-reboot','outsider','owner')`,
	} {
		if _, e := db.ExecContext(ctx, q); e != nil {
			t.Fatal(q, e)
		}
	}
	real, unknown := input.Registration.RegistrationID, strings.Repeat("9", 32)
	// The registration is unconfirmed: the owner of the covered machine gets
	// the state answer, everyone else the unknown-id answer.
	if _, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, real, "own", true); !errors.Is(e, ErrConflict) {
		t.Fatal("own unconfirmed registration", e)
	}
	for _, c := range []struct{ actor, project, machine, registration string }{
		{"outsider", "foreign-reboot", start.MachineID, real},
		{"outsider", "foreign-reboot", start.MachineID, unknown},
		{"outsider", "foreign-reboot", strings.Repeat("7", 32), real},
		{"operator", execProject, strings.Repeat("7", 32), real},
		{"operator", execProject, start.MachineID, unknown},
	} {
		if _, e := s.AdmitRebootRetirement(ctx, c.actor, c.project, c.machine, c.registration, "retire-probe", true); !errors.Is(e, ErrUnauthorized) {
			t.Fatalf("retirement %+v: %v", c, e)
		}
		if _, e := s.AdmitRebootCollection(ctx, c.actor, c.project, c.machine, c.registration, "collect-probe", true); !errors.Is(e, ErrUnauthorized) {
			t.Fatalf("collection %+v: %v", c, e)
		}
	}
}
