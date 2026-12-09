//go:build integration

package machines

// M7-03 source remainders (exit-gate slice M7-S7): the reused-key probes for
// the keyed admissions whose key is stored outside `operations` and that
// TestKeyedMachineRoutesOutsideOperationsCheckOwnershipFirst does not cover:
// keepalive leases and reboot retirement and collection (SEC-58 residual;
// "Keepalive and reboot retire/collect already checked first" had no test).

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// A keepalive key is scoped to the machine and the auth session, and
// AcquireKeepalive checks the machine in the project (idleMachine) before the
// key. Reusing an own lease's key for an unknown machine or another
// project's machine answers ErrUnauthorized like a fresh key and records no
// lease; the own machine still replays the lease, and a changed request on it
// is a conflict.
func TestKeepaliveChecksMachineBeforeReusedKey(t *testing.T) {
	s, db, ctx, _, c, template := execStoreFixture(t)
	if e := s.ConfigureQuota(ctx, "admin", "foreign-project", Quota{Pool: "lab", Machines: 2, VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	foreign, _, e := s.Create(ctx, "foreign", "foreign-project", "foreign-machine", template.ID)
	if e != nil {
		t.Fatal("foreign machine", e)
	}
	p := terminalTestPrincipal(t, db, ctx, "operator")
	const reused = "reused"
	lease, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, reused, 60)
	if e != nil {
		t.Fatal("own lease", e)
	}
	count := func() int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_keepalive_leases`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	before := count()
	for _, m := range []struct{ name, machine string }{{"an unknown", strings.Repeat("d", 32)}, {"a foreign", foreign.ID}} {
		for _, key := range []string{"fresh", reused} {
			if _, e := s.AcquireKeepalive(ctx, p, execProject, m.machine, key, 60); !errors.Is(e, ErrUnauthorized) {
				t.Errorf("keepalive of %s machine with the %s key: %v, want ErrUnauthorized", m.name, key, e)
			}
			if _, e := s.AcquireKeepalive(ctx, p, execProject, m.machine, key, 90); !errors.Is(e, ErrUnauthorized) {
				t.Errorf("changed keepalive of %s machine with the %s key: %v, want ErrUnauthorized", m.name, key, e)
			}
		}
	}
	if n := count(); n != before {
		t.Errorf("refused keepalives recorded rows %d -> %d", before, n)
	}
	if again, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, reused, 60); e != nil || again.ID != lease.ID {
		t.Errorf("own lease replay: %v %v", again.ID, e)
	}
	if _, e := s.AcquireKeepalive(ctx, p, execProject, c.MachineID, reused, 90); !errors.Is(e, ErrConflict) {
		t.Errorf("own lease with a changed request: %v, want ErrConflict", e)
	}
}

// Reboot retirement and collection keep their keys in
// machine_reboot_retirements and machine_reboot_collections (per project).
// Both check that the registration covers the named machine in the project
// (bodyRecordOwned) before the key. With the project's retirement and
// collection keys in use, naming an unknown machine or an unknown
// registration under the used key answers ErrUnauthorized like a fresh key,
// never the changed-request ErrConflict that the stored record gives, and
// records nothing. The own machine replays its record under the key, and the
// own machine with another covering registration is the changed request.
func TestRebootAdmissionsCheckRegistrationBeforeReusedKey(t *testing.T) {
	f := newRebootCollectionCP(t, false, false)
	machine, first := f.start.MachineID, f.input.Registration.RegistrationID
	const reused = "reused"
	retirement, e := f.s.AdmitRebootRetirement(f.ctx, "operator", execProject, machine, first, reused, true)
	if e != nil {
		t.Fatal("retire", e)
	}
	r := f.input.Registration
	result := hostruntime.RebootRetirementResult{Version: retirement.Version, CommandSHA256: retirement.SHA256For(f.input.Graph), RetirementJournalSHA256: retirement.RetirementJournalSHA256For(f.input.Graph), CurrentGeneration: r.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}
	if e = f.s.CompleteRebootRetirement(f.ctx, f.cert, retirement.OperationID, result); e != nil {
		t.Fatal("complete retirement", e)
	}
	next := f.fresh(t, strings.Repeat("d", 32), f.input.Graph, 10*time.Minute)
	second := next.Registration.RegistrationID
	collection, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, second, reused, true)
	if e != nil {
		t.Fatal("collect", e)
	}
	count := func() string {
		t.Helper()
		var n string
		if e := f.db.QueryRowContext(f.ctx, `SELECT (SELECT count(*) FROM machine_reboot_retirements)||'/'||(SELECT count(*) FROM machine_reboot_collections)||'/'||(SELECT count(*) FROM operations)`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	before := count()
	ghostMachine, ghostRegistration := strings.Repeat("7", 32), strings.Repeat("9", 32)
	for _, c := range []struct{ name, machine, registration string }{
		{"an unknown machine", ghostMachine, first},
		{"an unknown machine (collection registration)", ghostMachine, second},
		{"an unknown registration", machine, ghostRegistration},
	} {
		for _, key := range []string{"fresh", reused} {
			if _, e := f.s.AdmitRebootRetirement(f.ctx, "operator", execProject, c.machine, c.registration, key, true); !errors.Is(e, ErrUnauthorized) {
				t.Errorf("retirement naming %s with the %s key: %v, want ErrUnauthorized", c.name, key, e)
			}
			if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, c.machine, c.registration, key, true); !errors.Is(e, ErrUnauthorized) {
				t.Errorf("collection naming %s with the %s key: %v, want ErrUnauthorized", c.name, key, e)
			}
		}
	}
	if n := count(); n != before {
		t.Errorf("refused reboot admissions recorded rows %s -> %s", before, n)
	}
	if again, e := f.s.AdmitRebootRetirement(f.ctx, "operator", execProject, machine, first, reused, true); e != nil || again.OperationID != retirement.OperationID {
		t.Errorf("own retirement replay: %v %v", again.OperationID, e)
	}
	if again, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, second, reused, true); e != nil || again.OperationID != collection.OperationID {
		t.Errorf("own collection replay: %v %v", again.OperationID, e)
	}
	if _, e := f.s.AdmitRebootRetirement(f.ctx, "operator", execProject, machine, second, reused, true); !errors.Is(e, ErrConflict) {
		t.Errorf("own retirement key with another registration: %v, want ErrConflict", e)
	}
	if _, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, first, reused, true); !errors.Is(e, ErrConflict) {
		t.Errorf("own collection key with another registration: %v, want ErrConflict", e)
	}
	if n := count(); n != before {
		t.Errorf("replays recorded rows %s -> %s", before, n)
	}
}
