//go:build integration

package machines

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// N3 (owner decision 2026-12-05; hostruntime interrupted_create_n3.go)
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

func n3Fixture(t *testing.T) (schedulingEnv, Command, string, *x509.Certificate) {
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
	return f, *c, m.ID, cert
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
			f, c, machine, cert := n3Fixture(t)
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

// A never-started stop has no guest proof. Cleanup still has to be verified
// before compute is released, and deletion must bind the original generation.
func TestN3InterruptedCreateDeleteReplay(t *testing.T) {
	f, c, machine, cert := n3Fixture(t)
	stopped := runtimeReport(c, "stopped", false)
	stopped.Status.Evidence.CleanupVerified = false
	if _, _, err := f.s.ObserveRuntime(f.ctx, cert, stopped); !errors.Is(err, ErrInvalid) {
		t.Fatal("unverified cleanup", err)
	}
	if cp, disk, active := n3Held(t, f, machine); !cp || !disk || !active {
		t.Fatal("unverified cleanup released capacity")
	}
	stopped.Status.Evidence.CleanupVerified = true
	if _, _, err := f.s.ObserveRuntime(f.ctx, cert, stopped); err != nil {
		t.Fatal(err)
	}
	d, _, err := f.s.Delete(f.ctx, "operator", "project", machine, "n3-delete")
	if err != nil {
		t.Fatal(err)
	}
	receipt := deleteReceipt(c, d, stopped)
	other := c
	other.NodeGeneration = strings.Repeat("f", 64)
	for _, tc := range []struct {
		name   string
		change func(*hostruntime.DeleteReceipt)
		want   error
	}{
		{"missing disk proof", func(r *hostruntime.DeleteReceipt) { r.DisksRemoved = false }, ErrInvalid},
		{"wrong generation", func(r *hostruntime.DeleteReceipt) { r.CommandSHA256 = other.SHA256() }, ErrConflict},
		{"wrong profile", func(r *hostruntime.DeleteReceipt) { r.ProfileSHA256 = strings.Repeat("b", 64) }, ErrConflict},
		{"before recovery", func(r *hostruntime.DeleteReceipt) { r.DeletedAt = stopped.Status.StoppedAt.Add(-time.Second) }, ErrConflict},
	} {
		bad := receipt
		tc.change(&bad)
		if _, _, err := f.s.CompleteDelete(f.ctx, cert, bad); !errors.Is(err, tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
		if cp, disk, active := n3Held(t, f, machine); cp || !disk || !active {
			t.Fatalf("%s changed the recovered reservation", tc.name)
		}
	}
	done, replayed, err := f.s.CompleteDelete(f.ctx, cert, receipt)
	if err != nil || replayed || !done.ResourcesReleased {
		t.Fatal(done, replayed, err)
	}
	again, replayed, err := f.s.CompleteDelete(f.ctx, cert, receipt)
	if err != nil || !replayed || again != done {
		t.Fatal("delete replay", again, replayed, err)
	}
	// CKP-38: typed deletion releases the whole reservation. Its storage
	// release evidence is the completed receipt, not disk_released_at.
	if cp, _, active := n3Held(t, f, machine); cp || active {
		t.Fatal("completed delete held capacity")
	}
	assertCapacityInvariant(t, f.db, f.ctx)
}

// TestN3DiscardedStartIntentRetriesTheSameCommand: nothing is observed while
// the helper is fenced or after the discard; the retry reports the runtime.
func TestN3DiscardedStartIntentRetriesTheSameCommand(t *testing.T) {
	f, c, machine, cert := n3Fixture(t)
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
