//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// SEC-58: the project methods that name a publication, snapshot or machine
// check that it belongs to the project before they read the
// idempotency record. A key the project already used for another request of
// the same action therefore cannot turn the refusal of an unknown or foreign
// id into a changed-request 409: it answers 403 like a fresh key. For an own
// id the record still decides (changed request 409, replay).
func TestKeyedProjectMethodsCheckOwnershipBeforeIdempotency(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	// The foreign owner's project has machine and publication quota, so its
	// quota locks succeed and only the ownership check can refuse.
	if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 1, VCPUs: 1, MemoryMiB: 512, DiskMiB: 512}); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfigurePublicationQuota(ctx, "admin", "foreign-project", PublicationQuota{RemoteMiB: 1024, PendingLimit: 1}); e != nil {
		t.Fatal(e)
	}
	ghost := strings.Repeat("d", 32)
	const reused = "reused"
	type method struct {
		action string
		real   string // an id of "project" the method names
		call   func(actor, project, id, key string) error
	}
	methods := []method{
		{"snapshot.publication.delete", p.ID, func(actor, project, id, key string) error {
			_, _, e := s.TombstonePublication(ctx, actor, project, id, key, time.Hour)
			return e
		}},
		{"snapshot.publish.cancel", p.ID, func(actor, project, id, key string) error {
			_, _, e := s.CancelPublication(ctx, actor, project, id, key)
			return e
		}},
		{"machine.restore.publication", p.ID, func(actor, project, id, key string) error {
			_, _, e := s.RestorePublication(ctx, actor, project, id, key, backend)
			return e
		}},
		{"snapshot.publish", snap.ID, func(actor, project, id, key string) error {
			_, _, e := s.CreatePublication(ctx, actor, project, id, key, backend)
			return e
		}},
		{"machine.restore.abort", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.AbortPublicationRestore(ctx, actor, project, id, key)
			return e
		}},
		// The machine and snapshot methods follow the same order.
		{"machine.start", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Start(ctx, actor, project, id, key)
			return e
		}},
		{"machine.stop", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Stop(ctx, actor, project, id, key)
			return e
		}},
		{"machine.delete", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Delete(ctx, actor, project, id, key)
			return e
		}},
		{"machine.suspend", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Suspend(ctx, actor, project, id, key)
			return e
		}},
		{"machine.resume", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.Resume(ctx, actor, project, id, key)
			return e
		}},
		{"snapshot.create", snap.SourceMachineID, func(actor, project, id, key string) error {
			_, _, e := s.CreateSnapshot(ctx, actor, project, id, key)
			return e
		}},
		{"snapshot.delete", snap.ID, func(actor, project, id, key string) error {
			_, _, e := s.DeleteSnapshot(ctx, actor, project, id, key)
			return e
		}},
		{"machine.restore", snap.ID, func(actor, project, id, key string) error {
			_, _, e := s.RestoreSnapshot(ctx, actor, project, id, key)
			return e
		}},
	}
	operations := func() int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	// Both projects already used the key for every action, with a request no
	// call below makes.
	for _, m := range methods {
		for _, project := range []string{"project", "foreign-project"} {
			op, e := id()
			if e != nil {
				t.Fatal(e)
			}
			if _, e = db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,$2,$3,$4,decode(repeat('b',64),'hex'),'{}','failed')`, op, project, m.action, reused); e != nil {
				t.Fatal(m.action, e)
			}
		}
	}
	before := operations()
	for _, m := range methods {
		for _, c := range []struct{ name, actor, project, id string }{
			{"project operator/own-ghost", "operator", "project", ghost},
			{"foreign owner/cross-real", "foreign", "foreign-project", m.real},
			{"foreign owner/cross-ghost", "foreign", "foreign-project", ghost},
			{"viewer/own-real", "viewer", "project", m.real},
			{"non-member/real", "foreign", "project", m.real},
		} {
			for _, key := range []string{"fresh", reused} {
				if e := m.call(c.actor, c.project, c.id, key); !errors.Is(e, ErrUnauthorized) {
					t.Errorf("%s by %s with %s key: %v, want ErrUnauthorized", m.action, c.name, key, e)
				}
			}
		}
		// An own id under the used key is a changed request.
		if e := m.call("operator", "project", m.real, reused); !errors.Is(e, ErrConflict) {
			t.Errorf("%s of an own id with the used key: %v, want ErrConflict", m.action, e)
		}
	}
	if n := operations(); n != before {
		t.Fatal("refused calls recorded operations", before, n)
	}

	// A real own request replays after the change, and its key reused for an
	// unknown id answers like an unknown id.
	tomb, replay, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour)
	if e != nil || replay {
		t.Fatal("own delete", tomb, e)
	}
	if again, replay, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour); e != nil || !replay || again.OperationID != tomb.OperationID {
		t.Fatal("own delete replay", again, e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", ghost, "delete", time.Hour); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("delete key reused for an unknown id", e)
	}
	if _, _, e = s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", 2*time.Hour); !errors.Is(e, ErrConflict) {
		t.Fatal("delete key reused with a changed grace", e)
	}
}
