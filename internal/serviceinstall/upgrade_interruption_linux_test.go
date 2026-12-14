package serviceinstall

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUpgradeInterruptionLocked(t *testing.T) {
	for _, name := range []string{"initial", "after rollback", "before pending", "after pending", "completed stage", "torn pending", "wrong pending", "missing pending", "pending drift", "rollback receipt drift", "tail drift", "reopen torn", "gap", "unknown", "terminal receipt", "missing issuance", "omitted consumption", "archive drift", "approval", "unlocked", "shared", "other descriptor", "wrong data", "lock lost", "cancel"} {
		t.Run(name, func(t *testing.T) {
			c := newLockedCatalogFixture(t, name)
			j, f := c.j, c.f
			data := j.data
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n, seq := 7, 2
			want := upgradeRetainUnknown
			switch name {
			case "initial":
				n, seq, want = 1, 1, upgradeInspectStaging
			case "after rollback":
				want = upgradeInspectBackups
			case "before pending":
				n, want = 10, upgradeRetainReopened
			case "after pending":
				n, want = 11, upgradeRetainReopened
			case "completed stage":
				n, want = 13, upgradeRetainReopened
			case "torn pending", "wrong pending", "missing pending", "reopen torn", "pending drift":
				n = 11
			}
			_, tail := interruptedUpgradeFixture(t, f, n)
			dir := filepath.Join(data.Name(), "service-upgrade", fmt.Sprintf("%04d-%s", seq, tail.Reviewed))
			journalOK(t, os.MkdirAll(dir, 0700))
			switch name {
			case "reopen torn":
				tail.Records["admission_reopen_intent.json"] = "{"
			case "gap":
				delete(tail.Records, "staged.json")
			case "unknown":
				tail.Records["extra.json"] = "{}"
			case "terminal receipt":
				tail.Records["receipt.json"] = "{}"
			case "approval":
				tail.Reviewed = hash(nil)
			case "unlocked":
				journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
			case "shared":
				journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_SH))
			case "other descriptor":
				var err error
				data, err = os.Open(data.Name())
				journalOK(t, err)
				defer data.Close()
			case "wrong data":
				tail.Proof.Host.DataInode++
			}
			for file, raw := range tail.Records {
				journalOK(t, os.WriteFile(filepath.Join(dir, file), []byte(raw), 0600))
			}
			if n >= 11 && name != "missing pending" {
				auth := f.b.AuthorizationSHA256
				if name == "wrong pending" {
					auth = hash(nil)
				}
				raw := fmt.Sprintf(`{"authorization_sha256":%q,"plan_sha256":%q}`, auth, tail.Reviewed)
				if name == "torn pending" {
					raw = "{"
				}
				journalOK(t, os.WriteFile(j.pending, []byte(raw), 0400))
				journalOK(t, os.Chown(j.pending, int(UID), int(GID)))
			}
			fetch := c.w.Fetch
			c.w.Fetch = func(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				h, sig, err := fetch(ctx, node, install, nonce)
				if *c.reads == 4 {
					switch name {
					case "tail drift":
						path := filepath.Join(dir, "intent.json")
						journalOK(t, os.WriteFile(path+".new", []byte(tail.Records["intent.json"]), 0600))
						journalOK(t, os.Rename(path+".new", path))
					case "pending drift":
						journalOK(t, os.Remove(j.pending))
					case "lock lost":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					case "cancel":
						cancel()
					}
				}
				return h, sig, err
			}
			before, err := scanInterruptedJournal(data)
			journalOK(t, err)
			got, err := c.w.reviewInterruptedLocked(ctx, data, c.s, c.prior, c.rows, tail.Reviewed, string(upgradeJSON(t, tail.Proof)))
			if got != want || want == upgradeRetainUnknown && err != ErrRecoveryRequired || want != upgradeRetainUnknown && err != nil {
				t.Fatalf("got %v, %v after %d reads, want %v", got, err, *c.reads, want)
			}
			switch name {
			case "tail drift", "pending drift", "rollback receipt drift", "lock lost", "cancel":
				if *c.reads != 4 {
					t.Fatal("did not reach second challenge")
				}
			case "unlocked", "shared", "other descriptor":
				if *c.reads != 0 {
					t.Fatal("challenged without exclusive lock")
				}
			}
			if want != upgradeRetainUnknown {
				after, err := scanInterruptedJournal(data)
				journalOK(t, err)
				if !reflect.DeepEqual(before, after) {
					t.Fatal("review changed journal")
				}
				if used, err := c.s.readJournal(ctx, data); err != ErrRecoveryRequired || used != nil {
					t.Fatal("ordinary replay accepted interruption")
				}
			}
		})
	}
}

// A valid CP signature and a retained row with the same grant ID are
// insufficient. The issuer must have retained this exact envelope, even
// when intent is the only stage written and the settled history is empty.
func TestUpgradeInterruptionRequiresExactIssuance(t *testing.T) {
	for i, stage := range upgradeReplayFixture().Attempts[1].Stages {
		t.Run(stage, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "initial")
			// Leave the challenged head, row count and ID alone. Build a
			// different, independently valid envelope with the same key.
			c.f.a.ExpiresAt = c.f.a.ExpiresAt.Add(-time.Second)
			prior, tail := interruptedUpgradeFixture(t, c.f, i+1)
			if _, err := classifyUpgradeInterruption(prior, tail); err != nil || hash(c.raw) == c.f.b.AuthorizationSHA256 {
				t.Fatal("expected a valid interrupted chain with a different grant", err)
			}
			dir := filepath.Join(c.j.data.Name(), "service-upgrade", tail.Directory)
			journalOK(t, os.MkdirAll(dir, 0700))
			for file, raw := range tail.Records {
				journalOK(t, os.WriteFile(filepath.Join(dir, file), []byte(raw), 0600))
			}
			if tail.Pending == upgradeMarkerPresent {
				raw := fmt.Sprintf(`{"authorization_sha256":%q,"plan_sha256":%q}`, c.f.b.AuthorizationSHA256, tail.Reviewed)
				journalOK(t, os.WriteFile(c.j.pending, []byte(raw), 0400))
				journalOK(t, os.Chown(c.j.pending, int(UID), int(GID)))
			}
			got, err := c.w.reviewInterruptedLocked(t.Context(), c.j.data, c.s, c.prior, c.rows, tail.Reviewed, string(upgradeJSON(t, tail.Proof)))
			if got != upgradeRetainUnknown || err != ErrRecoveryRequired || *c.reads != 2 {
				t.Fatalf("review returned %v, %v after %d issuer reads", got, err, *c.reads)
			}
		})
	}
}
