package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestIntentOwnerReadbackBoundaries(t *testing.T) {
	ordinary := upgradeLaunchScope{}
	limited := ordinary
	limited.intent.slot = hash([]byte("reserved"))
	for _, d := range []upgradeDisposition{upgradeRetainUnknown, upgradeInspectStaging, upgradeInspectAdmission, upgradeInspectBackups, upgradeRetainStateRisk, upgradeRetainReopened, 255} {
		for _, present := range []bool{false, true} {
			want := d == upgradeInspectStaging && !present
			known := d != upgradeRetainUnknown && d != 255
			if limited.allowsReadback(d, present) != want || ordinary.allowsReadback(d, present) != known {
				t.Fatalf("unexpected owner readback for disposition %d, target present %v", d, present)
			}
		}
	}
}

func fixtureOwnerPin(t *testing.T, pin upgradeOwnerPin) string {
	t.Helper()
	return hash(upgradeJSON(t, [3]upgradeJournalStamp{pin.dir, pin.file, pin.empty}))
}

// Invoked by the opted-in signed_owner_exit subtest after the supervisor
// has reserved the slot, acknowledged staging, reaped the writer and died.
// The controller retained the original pins before the supervisor started.
func checkOccupiedReview(t *testing.T, ctx context.Context, r occupiedUpgradeReview, a upgradeIntentArchive, data, opt *os.File, c lockedCatalogFixture, observation string, before *interruptedJournal) {
	t.Helper()
	scope := r.scope
	raw := scope.ownerRecord(r.trust, r.pin.dir, r.pin.file, r.pin.empty)
	stamp, matches := readOwnerAttempt(r.root, string(raw))
	if len(raw) == 0 || !matches {
		t.Fatal("lost the original owner claim")
	}
	refuse := func(reason string, owner occupiedUpgradeReview, reader upgradeIntentArchive, expectedReads int) {
		t.Helper()
		reads := *c.reads
		got, present, err := owner.review(ctx, opt, c.w, c.s, c.prior, c.rows, observation, reader)
		if got != upgradeRetainUnknown || present || err != ErrRecoveryRequired || *c.reads != reads+expectedReads {
			t.Fatal("unsafe occupied-slot review", reason, got, present, err, *c.reads-reads)
		}
	}
	early := a
	early.pin.Open = func(context.Context) (*upgradegrant.CustodyStream, error) {
		t.Fatal("custody reached before checking exclusion and the occupied slot")
		return nil, ErrRecoveryRequired
	}
	refuse("writer still holds DATA", r, early, 0)
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
	lockPath := filepath.Join(r.root.Name(), upgradeOwnerLockName)
	lock, err := os.Open(lockPath)
	journalOK(t, err)
	journalOK(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	refuse("service owner busy", r, early, 0)
	journalOK(t, lock.Close())
	wrong := r
	wrong.pin.empty.Ino++
	refuse("different original slot", wrong, early, 0)
	wrong = r
	wrong.trust = hash(nil)
	refuse("different original admission", wrong, early, 0)
	wrong = r
	wrong.check = nil
	refuse("missing owner", wrong, early, 0)
	wrong = r
	wrong.check = func(context.Context) error { return ErrRecoveryRequired }
	refuse("owner refusal", wrong, early, 0)
	if _, err := a.load(ctx); err != ErrRecoveryRequired {
		t.Fatal("standalone reader accepted an owner-bound commitment")
	}

	reads := *c.reads
	got, present, err := r.review(ctx, opt, c.w, c.s, c.prior, c.rows, observation, a)
	if err != nil || !present || got != upgradeInspectAdmission || *c.reads != reads+4 {
		t.Fatal("owner-bound post-exit review failed", got, present, err, *c.reads-reads)
	}
	if current, ok := readOwnerAttempt(r.root, string(raw)); !ok || current != stamp {
		t.Fatal("diagnosis modified the occupied slot")
	}
	if _, err := pinUpgradeOwner(r.root); err != ErrRecoveryRequired || leaseBusyAfterWait(t, lockPath) {
		t.Fatal("diagnosis changed eligibility or retained the service lock")
	}

	// Lose authority after the signed-history calls. A last owner check
	// cannot release the diagnosis even if the callback returns success.
	wrong = r
	lost := make(chan struct{})
	wrong.lost = lost
	reads = *c.reads
	wrong.check = func(context.Context) error {
		if *c.reads > reads {
			close(lost)
		}
		return nil
	}
	refuse("late owner loss", wrong, a, 4)

	// A byte-identical rewrite after the history calls must fail both
	// immediately and on a fresh diagnostic with the original owner pins.
	reads = *c.reads
	changed := false
	wrong = r
	slotPath := filepath.Join(r.root.Name(), upgradeOwnerAttemptName)
	wrong.check = func(context.Context) error {
		if *c.reads > reads && !changed {
			f, err := os.OpenFile(slotPath, os.O_WRONLY, 0)
			journalOK(t, err)
			n, err := f.WriteAt(raw, 0)
			journalOK(t, err)
			journalOK(t, f.Sync())
			journalOK(t, f.Close())
			if n != len(raw) {
				t.Fatal("short slot rewrite")
			}
			changed = true
		}
		return nil
	}
	refuse("late slot rewrite", wrong, a, 4)
	current, ok := readOwnerAttempt(r.root, string(raw))
	if !changed || !ok || current.Ino != stamp.Ino || current.Changed == stamp.Changed {
		t.Fatal("fixture did not rewrite the original occupied inode")
	}
	refuse("rewritten slot", r, a, 0)
	journalOK(t, os.Rename(slotPath, slotPath+".old"))
	journalOK(t, exclusive(slotPath, raw, 0600))
	refuse("copied slot", r, early, 0)
	if _, err := pinUpgradeOwner(r.root); err != ErrRecoveryRequired || leaseBusyAfterWait(t, lockPath) {
		t.Fatal("failed review released the reservation or left the owner locked")
	}
	final, err := lockData(scope.dataDir)
	journalOK(t, err)
	defer final.Close()
	after, err := scanInterruptedJournal(final)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("occupied-slot review changed the installation", err)
	}
}
