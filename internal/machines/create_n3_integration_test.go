//go:build integration

package machines

import (
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// N3 (draft, awaiting the owner decision; hostruntime interrupted_create_n3.go)
// changes only the helper. These tests pin that the control plane needs no
// change for either outcome: no migration, no new wire field.
//
//   - LNX-18: the recovery of an interrupted create whose kernel objects were
//     removed under an attribution publishes the same never-started terminal
//     as LNX-01 recovery. Observing it releases compute only; the disk stays
//     held until an exact deletion.
//   - LNX-19: a discarded zero-length start intent publishes nothing. The
//     acknowledged command is not redelivered, the reservation stays held,
//     and the agent's retry of the same command reports the runtime once.

func n3Fixture(t *testing.T) (schedulingEnv, Command, string) {
	t.Helper()
	f := schedulingFixture(t)
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	if f.s.signer, e = executiongrant.NewSigner(key); e != nil {
		t.Fatal(e)
	}
	f.capacity(t, "node-a", 1)
	cert := deliveryCert(t, f.db, f.ctx, "node-a")
	m, _, e := f.s.Create(f.ctx, "operator", "project", "n3", f.template.ID)
	if e != nil {
		t.Fatal(e)
	}
	c, e := f.s.NextCommand(f.ctx, cert)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = f.s.AckCommand(f.ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	return f, *c, m.ID
}

func n3Held(t *testing.T, f schedulingEnv, machine string) (compute, disk, full bool) {
	t.Helper()
	if e := f.db.QueryRowContext(f.ctx, `SELECT compute_released_at IS NULL, disk_released_at IS NULL, released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, machine).Scan(&compute, &disk, &full); e != nil {
		t.Fatal(e)
	}
	return
}

// TestN3UnpinnedRecoveryTerminalReleasesComputeOnly feeds the control plane
// the status of a receipt the helper accepts as an LNX-18 recovery.
func TestN3UnpinnedRecoveryTerminalReleasesComputeOnly(t *testing.T) {
	for _, attribution := range []string{hostruntime.AttributionKernelIntent, hostruntime.AttributionOperatorEvidence} {
		t.Run(attribution, func(t *testing.T) {
			f, c, machine := n3Fixture(t)
			cert := deliveryCert(t, f.db, f.ctx, "node-a")
			stopped := runtimeReport(c, "stopped", false)
			receipt := hostruntime.RecoveryReceipt{Version: 1, Scope: "persistent_linux_recovery", RecoveryRequest: hostruntime.RecoveryRequest{OperationID: c.OperationID, CommandSHA256: c.SHA256(), RecoveryID: strings.Repeat("e", 32)}, ProfileSHA256: stopped.Status.ProfileSHA256, RecoveredAtUTC: *stopped.Status.StoppedAt, Cause: hostruntime.RecoveryCauseInterruptedCreate, CleanupVerified: true, DisksPreserved: true, Status: stopped.Status, Attribution: attribution, AttributionSHA256: strings.Repeat("1", 64)}
			if !receipt.Valid() {
				t.Fatal("the helper would not publish this receipt")
			}
			r, replayed, e := f.s.ObserveRuntime(f.ctx, cert, stopped)
			if e != nil || replayed || !r.Applied || !r.ReservationsHeld {
				t.Fatal(r, e)
			}
			if cp, d, all := n3Held(t, f, machine); cp || !d || !all {
				t.Fatal("recovered interrupted create must release compute only", cp, d, all)
			}
			if again, replayed, e := f.s.ObserveRuntime(f.ctx, cert, stopped); e != nil || !replayed || again.ObservedState != r.ObservedState {
				t.Fatal("terminal replay", e)
			}
			// A later "running" report for the same command never revives it.
			running := runtimeReport(c, "running", true)
			running.ReportKey = strings.Repeat("4", 32)
			if r, _, e := f.s.ObserveRuntime(f.ctx, cert, running); e == nil && r.Applied && r.ObservedState == "running" {
				t.Fatal("a stopped interrupted create was revived")
			}
			if cp, d, all := n3Held(t, f, machine); cp || !d || !all {
				t.Fatal("reservation changed after the terminal", cp, d, all)
			}
			assertCapacityInvariant(t, f.db, f.ctx)
		})
	}
}

// TestN3DiscardedStartIntentRetriesTheSameCommand: nothing is observed while
// the helper is fenced or after the discard; the retry reports the runtime.
func TestN3DiscardedStartIntentRetriesTheSameCommand(t *testing.T) {
	f, c, machine := n3Fixture(t)
	cert := deliveryCert(t, f.db, f.ctx, "node-a")
	if next, e := f.s.NextCommand(f.ctx, cert); e != nil || next != nil {
		t.Fatal("acknowledged command redelivered", next, e)
	}
	if cp, d, all := n3Held(t, f, machine); !cp || !d || !all {
		t.Fatal("unobserved create released", cp, d, all)
	}
	// The slot stays reserved: a second machine does not fit.
	if _, _, e := f.s.Create(f.ctx, "operator", "project", "n3-other", f.template.ID); e == nil {
		t.Fatal("slot of a discarded-intent create reused")
	}
	running := runtimeReport(c, "running", true)
	running.Status.StartedAt = time.Now().UTC().Add(-time.Second)
	r, replayed, e := f.s.ObserveRuntime(f.ctx, cert, running)
	if e != nil || replayed || !r.Applied || r.ObservedState != "running" || !r.ReservationsHeld {
		t.Fatal(r, e)
	}
	if cp, d, all := n3Held(t, f, machine); !cp || !d || !all {
		t.Fatal("running retry changed the reservation", cp, d, all)
	}
	if rows := createRows(t, f); rows["operations"] != 1 || rows["machines"] != 1 || rows["machine_reservations"] != 1 || rows["machine_incarnations"] != 1 {
		t.Fatal(rows)
	}
	assertCapacityInvariant(t, f.db, f.ctx)
}
