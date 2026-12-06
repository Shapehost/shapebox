package m3teardown

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestTransitionStateClassification: every field of the r4 transition
// snapshot is a count the pin binds, a row that must be settled
// (transitionSettled, whatever the pin says) or a G18 cancellation
// (transitionCanceled: escalation). A new field must be classified here, and
// each settled or canceled field alone makes r4 refuse.
func TestTransitionStateClassification(t *testing.T) {
	counts := map[string]bool{"checkpoints": true, "resume_attempts": true, "resume_retirements": true, "resume_disposals": true,
		"ordinary_resume_disposals": true, "transition_attempts": true, "lifecycle_collection": true, "lifecycle_cleanup": true,
		"lifecycle_other": true, "preparations": true}
	settled := map[string]bool{"checkpoints_not_retired": true, "resume_retirements_incomplete": true, "resume_disposals_incomplete": true,
		"transition_attempts_incomplete": true, "lifecycle_incomplete": true, "owner_observations_incomplete": true,
		"execution_grants_unexpired": true, "preparations_unexpired": true}
	canceled := map[string]bool{"transition_cancellations": true, "incarnations_transition_canceled": true}
	typ := reflect.TypeOf(TransitionState{})
	if typ.NumField() != len(counts)+len(settled)+len(canceled) {
		t.Fatalf("%d fields, %d classified", typ.NumField(), len(counts)+len(settled)+len(canceled))
	}
	if err := transitionSettled(TransitionState{}); err != nil {
		t.Fatal(err)
	}
	if err := transitionCanceled(TransitionState{}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("json")
		// Each key is read exactly once by the fixed query.
		if n := strings.Count(transitionQuery, "'"+tag+"', (SELECT count(*) FROM "); n != 1 {
			t.Fatalf("%s appears %d times in transitionQuery", tag, n)
		}
		var s TransitionState
		reflect.ValueOf(&s).Elem().Field(i).SetInt(1)
		es, ec := transitionSettled(s), transitionCanceled(s)
		switch {
		case counts[tag]:
			if es != nil || ec != nil {
				t.Fatalf("%s is a pinned count, refused: %v %v", tag, es, ec)
			}
		case settled[tag]:
			if es == nil || !strings.Contains(es.Error(), tag+"=1") || ec != nil {
				t.Fatalf("%s=1 not refused as unsettled: %v %v", tag, es, ec)
			}
		case canceled[tag]:
			if ec == nil || !strings.Contains(ec.Error(), "stop and escalate") || es != nil {
				t.Fatalf("%s=1 not refused as an escalation: %v %v", tag, es, ec)
			}
		default:
			t.Fatalf("%s is not classified", tag)
		}
	}
	// The spec r4 is built from must itself be settled and free of
	// cancellations (the pin PR replaces its counts from W5).
	for _, in := range []*Installation{CurrentM5, InstallM520261130, InstallM520261127, InstallM520261122, InstallM520261120} {
		if err := transitionSettled(in.M5.Transition); err != nil {
			t.Fatal(in.Name, err)
		}
		if err := transitionCanceled(in.M5.Transition); err != nil {
			t.Fatal(in.Name, err)
		}
	}
	// The rerun's database is fresh: the first install's W3b checkpoint and
	// resume attempt are not in it, and nothing else differs.
	d := m5SuccessTransition
	d.Checkpoints--
	d.ResumeAttempts--
	if m5RerunSuccessTransition != d {
		t.Fatalf("rerun success path %+v, want the first install's less W3b's rows %+v", m5RerunSuccessTransition, d)
	}
}

// TestTransitionQueryNamesThe0068Rows binds the cancellation counts to the
// migration that defines them, and keeps the raw incomplete-attempt predicate
// that PR #508's characterization test pins.
func TestTransitionQueryNamesThe0068Rows(t *testing.T) {
	m, err := os.ReadFile("../../migrations/0068_checkpoint_transition_cancellation.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, def := range []string{"CREATE TABLE checkpoint_transition_cancellations (", "ALTER TABLE machine_incarnations ADD COLUMN transition_canceled_at timestamptz;"} {
		if !strings.Contains(string(m), def) {
			t.Fatalf("migration 0068 no longer defines %q", def)
		}
	}
	for _, q := range []string{
		`'transition_cancellations', (SELECT count(*) FROM checkpoint_transition_cancellations)`,
		`'incarnations_transition_canceled', (SELECT count(*) FROM machine_incarnations WHERE transition_canceled_at IS NOT NULL)`,
		`'transition_attempts_incomplete', (SELECT count(*) FROM checkpoint_transition_attempts WHERE completed_at IS NULL)`,
	} {
		if !strings.Contains(transitionQuery, q) {
			t.Fatalf("transitionQuery lacks %s", q)
		}
	}
}
