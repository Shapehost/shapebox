package serviceinstall

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

func writeInterruptedPrefix(t *testing.T, c lockedCatalogFixture, stage string) upgradeInterruptedTail {
	t.Helper()
	n := slices.Index(upgradeReplayFixture().Attempts[1].Stages, stage) + 1
	if n == 0 {
		t.Fatal("unknown stage", stage)
	}
	_, tail := interruptedUpgradeFixture(t, c.f, n)
	dir := filepath.Join(c.j.data.Name(), "service-upgrade", tail.Directory)
	journalOK(t, os.MkdirAll(dir, 0700))
	for name, raw := range tail.Records {
		journalOK(t, os.WriteFile(filepath.Join(dir, name), []byte(raw), 0600))
	}
	return tail
}

func checkLockedInterruption(t *testing.T, c lockedCatalogFixture, tail upgradeInterruptedTail, want upgradeDisposition) {
	t.Helper()
	before, err := scanInterruptedJournal(c.j.data)
	journalOK(t, err)
	reads := *c.reads
	proof := string(upgradeJSON(t, tail.Proof))
	got, err := c.w.reviewInterruptedLocked(t.Context(), c.j.data, c.s, c.prior, c.rows, tail.Reviewed, proof)
	var wantErr error
	wantReads := 4
	if want == upgradeRetainUnknown {
		wantErr, wantReads = ErrRecoveryRequired, 0
	}
	if got != want || err != wantErr || *c.reads-reads != wantReads {
		t.Errorf("got %v, %v, %d issuer reads, want %v, %v, %d", got, err, *c.reads-reads, want, wantErr, wantReads)
	}
	if used, err := c.s.readJournal(t.Context(), c.j.data); used != nil || err != ErrRecoveryRequired {
		t.Fatal("unfinished attempt reopened ordinary replay")
	}
	after, err := scanInterruptedJournal(c.j.data)
	journalOK(t, err)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("diagnostic changed the journal or marker")
	}
}

func TestUpgradeInterruptedLockedStateRisk(t *testing.T) {
	writes := func(f *upgradeFixture) { f.e.Compat.Record.HelperStartWritesState = true }
	floor := func(f *upgradeFixture) { f.e.DataFloor = "v1.4.0" }
	target := func(f *upgradeFixture) { f.e.Compat.Record.NodeRollbackFloor = "v1.4.0" }
	for _, tc := range []struct {
		name, stage string
		configure   func(*upgradeFixture)
		want        upgradeDisposition
	}{
		{"writes", "admission_closed", writes, upgradeInspectAdmission},
		{"writes", "helper_quiescent", writes, upgradeRetainStateRisk},
		{"writes", "helper_verified", writes, upgradeRetainStateRisk},
		{"data floor", "helper_quiescent", floor, upgradeRetainStateRisk},
		{"target floor", "swap_intent", target, upgradeInspectBackups},
		{"target floor", "swapped", target, upgradeRetainStateRisk},
		{"target floor", "helper_verified", target, upgradeRetainStateRisk},
		{"target floor", "admission_reopen_intent", target, upgradeRetainReopened},
	} {
		t.Run(tc.name+"/"+tc.stage, func(t *testing.T) {
			c := newConfiguredLockedCatalogFixture(t, "initial", tc.configure)
			checkLockedInterruption(t, c, writeInterruptedPrefix(t, c, tc.stage), tc.want)
		})
	}
}

func TestUpgradeInterruptedLockedTerminalMarker(t *testing.T) {
	for _, stage := range []string{"admission_reopen_intent", "completed"} {
		t.Run(stage, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "initial")
			tail := writeInterruptedPrefix(t, c, stage)
			writeMarker := func(raw string) {
				t.Helper()
				journalOK(t, os.WriteFile(c.j.pending, []byte(raw), 0400))
				journalOK(t, os.Chown(c.j.pending, int(UID), int(GID)))
			}
			auth := c.f.b.AuthorizationSHA256
			writeMarker(fmt.Sprintf(`{"authorization_sha256":%q,"plan_sha256":%q}`, auth, tail.Reviewed))
			checkLockedInterruption(t, c, tail, upgradeRetainReopened)

			// Compute the matching terminal report without persisting its receipt.
			records := upgradeRecords(t, c.f, upgradeReplayFixture().Attempts[1])
			receipt := hash([]byte(records["receipt.json"]))
			raw := fmt.Sprintf(`{"authorization_sha256":%q,"plan_sha256":%q,"receipt_sha256":%q,"outcome":"completed"}`, auth, tail.Reviewed, receipt)
			report, err := parseUpgradeReport([]byte(raw))
			journalOK(t, err)
			if report != (upgradeReport{auth, tail.Reviewed, receipt, "completed"}) {
				t.Fatal("invalid terminal report fixture")
			}
			journalOK(t, os.Remove(c.j.pending))
			writeMarker(raw)
			checkLockedInterruption(t, c, tail, upgradeRetainUnknown)
		})
	}
}

func TestUpgradeInterruptedIntentMargin(t *testing.T) {
	c := newLockedCatalogFixture(t, "initial")
	c.f.e.CertificateExpires = c.f.now.Add(30 * time.Minute)
	tail := writeInterruptedPrefix(t, c, "admission_closed")
	checkLockedInterruption(t, c, tail, upgradeInspectAdmission)

	tail.Proof.CertificateExpires = tail.Proof.CertificateExpires.Add(-time.Nanosecond)
	proof := string(upgradeJSON(t, tail.Proof))
	got, err := c.w.reviewInterruptedLocked(t.Context(), c.j.data, c.s, c.prior, c.rows, tail.Reviewed, proof)
	if got != upgradeRetainUnknown || err != ErrRecoveryRequired {
		t.Fatal("accepted insufficient historical certificate margin", got, err)
	}
}
