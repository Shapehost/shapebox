//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
)

func TestAdmissionReplaySharedByCurrentProjectOperators(t *testing.T) {
	s, db, ctx, policy := admissionFixture(t)
	template := admissionTemplate(t, s, ctx, policy)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES('project','foreign','operator')`); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 2, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("2", 32)
	type result struct {
		m      Machine
		replay bool
		err    error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for _, actor := range []string{"operator", "foreign"} {
		go func() {
			<-start
			m, replay, err := NewStore(db).Create(ctx, actor, "project", key, template.ID)
			results <- result{m, replay, err}
		}()
	}
	close(start)
	a, b := <-results, <-results
	if a.err != nil || b.err != nil || a.replay == b.replay || a.m.ID == "" || a.m.ID != b.m.ID || a.m.OperationID != b.m.OperationID || a.m.AssignmentID != b.m.AssignmentID {
		t.Fatal("expected one admission shared by both operators", a, b)
	}
	assertAdmissionRows(t, db, ctx, 1)

	other, replay, err := NewStore(db).Create(ctx, "foreign", "foreign-project", key, template.ID)
	if err != nil || replay || other.ID == a.m.ID || other.OperationID == a.m.OperationID || other.AssignmentID == a.m.AssignmentID {
		t.Fatal("cross-project key collision", other, replay, err)
	}
	if _, _, err := s.Create(ctx, "foreign", "project", key, "changed"); !errors.Is(err, ErrConflict) {
		t.Fatal("changed request", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM project_memberships WHERE project_id='project' AND user_id='foreign'`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{template.ID, "changed"} {
		m, replay, err := NewStore(db).Create(ctx, "foreign", "project", key, id)
		if !errors.Is(err, ErrUnauthorized) || replay || m.ID != "" || m.OperationID != "" || m.AssignmentID != "" {
			t.Fatal("lost authority exposed replay", m, replay, err)
		}
	}
	m, replay, err := NewStore(db).Create(ctx, "foreign", "foreign-project", key, template.ID)
	if err != nil || !replay || m.ID != other.ID || m.OperationID != other.OperationID {
		t.Fatal("independent project replay", m, replay, err)
	}
	assertAdmissionRows(t, db, ctx, 2)
}
