//go:build integration

package machines

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// r4SettledKeys are the transition snapshot keys teardown r4 refuses whatever
// its pin says (internal/m3teardown/m5_host.go: transitionSettled), and the
// G18 cancellation keys it escalates on (transitionCanceled).
var r4SettledKeys = []string{"checkpoints_not_retired", "resume_retirements_incomplete", "resume_disposals_incomplete",
	"transition_attempts_incomplete", "lifecycle_incomplete", "owner_observations_incomplete",
	"execution_grants_unexpired", "preparations_unexpired", "transition_cancellations", "incarnations_transition_canceled"}

// r4TransitionQuery returns r4's transition snapshot query, read from its
// source so that this test runs exactly what r4 runs (m3teardown is a lab
// tool and is not imported by the product).
func r4TransitionQuery(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("../m3teardown/m5_host.go")
	if err != nil {
		t.Fatal(err)
	}
	const open = "const transitionQuery = `"
	s := string(src)
	i := strings.Index(s, open)
	if i < 0 {
		t.Fatal("r4 transitionQuery not found")
	}
	s = s[i+len(open):]
	j := strings.IndexByte(s, '`')
	if j < 0 {
		t.Fatal("r4 transitionQuery not terminated")
	}
	return s[:j]
}

// assertR4SettledEndState runs r4's transition snapshot over the database a
// success path left behind and requires every key r4 refuses regardless of
// its pin to be zero. r4 runs at M (window W6), long after K.3: the
// expiry-based keys are read as of ten minutes later (every launch, cleanup
// and preparation lifetime is at most nine minutes), the others as of now.
func assertR4SettledEndState(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	q := r4TransitionQuery(t)
	if strings.Count(q, "clock_timestamp()") != 2 {
		t.Fatal("r4 transitionQuery expiry predicates changed; update this test")
	}
	read := func(q string) map[string]int {
		var raw []byte
		if err := db.QueryRowContext(ctx, q).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var m map[string]int
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	later := read(strings.ReplaceAll(q, "clock_timestamp()", "(clock_timestamp()+interval '10 minutes')"))
	for _, k := range r4SettledKeys {
		if n, ok := later[k]; !ok || n != 0 {
			t.Errorf("r4 would refuse the success-path end state: %s=%d (present %v); snapshot %v", k, n, ok, later)
		}
	}
	if later["transition_attempts"] == 0 || later["lifecycle_collection"] == 0 || later["lifecycle_cleanup"] == 0 {
		t.Fatalf("not a transition success path end state: %v", later)
	}
	// Only the two expiry keys may differ now (a grant or a preparation
	// issued minutes ago is still live): nothing else depends on time.
	now := read(q)
	for k, n := range now {
		if k != "execution_grants_unexpired" && k != "preparations_unexpired" && n != later[k] {
			t.Errorf("%s=%d now, %d ten minutes later", k, n, later[k])
		}
	}
}
