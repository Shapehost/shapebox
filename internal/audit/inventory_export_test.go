package audit

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

func TestInventoryExportEvent(t *testing.T) {
	digest := strings.Repeat("a", 64)
	now := time.Now()
	e := Admin("admin", "node.inventory.export", OutcomeSucceeded).Target("", "node-a").Operation(digest).
		With("second_admin_id", "second", "install_plan_sha256", digest, "inventory_sha256", digest, "approval_sha256", digest).
		WithExpectedHead("installation", 42, [32]byte{1}).WithCommitWindow(now, now.Add(5*time.Minute))
	if _, err := validate(e.fill(t.Context())); err != nil {
		t.Fatal(err)
	}
	reject := func(event Event) {
		t.Helper()
		if _, err := validate(event.fill(t.Context())); !errors.Is(err, ErrInvalidEvent) {
			t.Fatal("invalid disclosure accepted", err)
		}
	}
	for k := range e.Details {
		partial := e
		partial.Details = maps.Clone(e.Details)
		delete(partial.Details, k)
		reject(partial)
		if strings.HasSuffix(k, "_sha256") {
			reject(e.With(k, "malformed"))
		}
	}
	reject(e.With("second_admin_id", e.ActorID))
	reject(e.With("machine_ids", "secret"))
	reject(e.Operation(""))
	reject(e.Target("project", e.TargetID))
	reject(e.Target("", ""))
	reject(e.WithExpectedHead("", 42, [32]byte{1}))
	reject(e.WithCommitWindow(now, now.Add(6*time.Minute)))
	changed := e
	changed.PlatformAdmin = false
	reject(changed)
	changed = e
	changed.expected = nil
	reject(changed)
	changed = e
	changed.window = nil
	reject(changed)
}

func TestApprovalWindowSamples(t *testing.T) {
	start := time.Unix(100, 0)
	end := start.Add(time.Minute)
	w := commitWindow{start, end}
	for _, occurred := range []time.Time{start.Add(-time.Microsecond), start, end.Add(-time.Microsecond), end} {
		for _, checked := range []time.Time{start.Add(-time.Microsecond), start, end.Add(-time.Microsecond), end} {
			want := (occurred.Equal(start) || occurred.Equal(end.Add(-time.Microsecond))) &&
				(checked.Equal(start) || checked.Equal(end.Add(-time.Microsecond)))
			if w.permits(occurred, checked) != want {
				t.Fatalf("unexpected approval for event %v and chain update %v", occurred, checked)
			}
		}
	}
}
