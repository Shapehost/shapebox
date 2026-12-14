//go:build integration

package machines

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestTerminalSessionCommit(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	machine := start.MachineID
	rollback := unconfirmedRelease(t, ctx, s, false)
	lost := unconfirmedRelease(t, ctx, s, true)
	create := func(store *Store) (TerminalSession, bool, error) {
		return store.CreateTerminal(ctx, p, execProject, machine, "commit", terminalTestSpec())
	}
	checkFailure := func(stage string, r TerminalSession, err error) {
		t.Helper()
		if !errors.Is(err, errReleaseCommit) {
			t.Fatalf("%s missed commit: %v", stage, err)
		}
		if !reflect.DeepEqual(r, TerminalSession{}) {
			t.Errorf("%s returned an unconfirmed session", stage)
		}
	}
	for i, store := range []*Store{rollback, lost, rollback} {
		r, replayed, err := create(store)
		checkFailure("create", r, err)
		if replayed {
			t.Error("unconfirmed replay")
		}
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM terminal_sessions WHERE request_key='commit' AND project_id=$1", execProject).Scan(&n); err != nil || n != min(i, 1) {
			t.Fatalf("create attempt %d left %d rows: %v", i, n, err)
		}
	}
	r, replayed, err := create(s)
	if err != nil || !replayed || r.ID == "" || r.Revision != 1 || r.Phase != "pending_epoch" {
		t.Fatal("missing durable replay", err)
	}
	read := func(store *Store) (TerminalSession, error) {
		return store.GetTerminal(ctx, p, execProject, machine, r.ID)
	}
	fault := func(stage string, store *Store, do func(*Store) (TerminalSession, error)) {
		t.Helper()
		got, err := do(store)
		checkFailure(stage, got, err)
	}
	fault("read", lost, read)
	step := func(name, phase string, do func(*Store) (TerminalSession, error)) {
		t.Helper()
		fault(name+" rollback", rollback, do)
		if got, err := read(s); err != nil || !reflect.DeepEqual(got, r) {
			t.Fatal(name, "rollback changed session", err)
		}
		fault(name+" lost acknowledgement", lost, do)
		got, err := read(s)
		if err != nil || got.Phase != phase || got.Revision != r.Revision+1 || got.OpenID != r.OpenID {
			t.Fatal(name, "missing durable update", err)
		}
		// Phase transitions require a fresh revision after an uncertain commit.
		r = got
		fault(name+" replay", rollback, do)
		if again, err := do(s); err != nil || !reflect.DeepEqual(again, r) {
			t.Fatal(name, "retry changed committed session", err)
		}
	}
	step("epoch", "opening", func(store *Store) (TerminalSession, error) {
		return store.BindTerminalEpoch(ctx, p, execProject, machine, r.ID, strings.Repeat("a", 32))
	})
	step("phase", "uncertain", func(store *Store) (TerminalSession, error) {
		return store.RecordTerminalPhase(ctx, p, execProject, machine, r.ID, "opening", "uncertain", r.Revision, nil)
	})
	step("close", "closed", func(store *Store) (TerminalSession, error) {
		return store.CloseTerminal(ctx, p, execProject, machine, r.ID)
	})
}
