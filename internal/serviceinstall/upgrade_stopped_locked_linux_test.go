package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeStoppedLocked(t *testing.T) {
	for _, stage := range []string{"admission_closed", "helper_started"} {
		for _, name := range []string{
			"stable", "earlier", "later", "bad old", "bad target", "old replaced before review", "unissued", "replace during witness",
			"observer error", "cancel", "unlock", "replace journal", "replace executable",
		} {
			t.Run(stage+"/"+name, func(t *testing.T) {
				c := newLockedCatalogFixture(t, "initial")
				prefix, previous, next := stage, "staged", "helper_quiescent"
				want := upgradeInspectAdmission
				if stage == "helper_started" {
					previous, next = "swapped", "helper_verified"
					want = upgradeInspectBackups
				}
				switch name {
				case "earlier":
					prefix = previous
				case "later":
					prefix = next
				case "unissued":
					c.rows = nil
				}
				tail := writeInterruptedPrefix(t, c, prefix)
				opt := upgradeFixtureOpt(t)
				install := func(digest, body string) string {
					t.Helper()
					dir := filepath.Join(opt.Name(), filepath.Base(releaseRoot), "releases", digest)
					upgradeFixtureReleaseDir(t, dir)
					path := filepath.Join(dir, "node-agent")
					if (body == "old" && name == "bad old") || (body == "new" && name == "bad target") {
						body = "bad" // Keep the expected byte count.
					}
					journalOK(t, exclusive(path, []byte(body), 0555))
					return path
				}
				old := install(c.f.e.Installed.Agent.SHA256, "old")
				target := install(c.f.b.TargetAgentSHA256, "new")
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				// Preserve the bytes while changing the inode under review.
				replace := func(path, body string, mode os.FileMode) {
					t.Helper()
					journalOK(t, exclusive(path+".new", []byte(body), mode))
					journalOK(t, os.Rename(path+".new", path))
				}
				replacePlan := func() {
					t.Helper()
					replace(filepath.Join(c.j.data.Name(), "service-upgrade", tail.Directory, "plan.json"), tail.Records["plan.json"], 0600)
				}
				if name == "replace during witness" {
					fetch := c.w.Fetch
					c.w.Fetch = func(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
						head, sig, err := fetch(ctx, node, install, nonce)
						if *c.reads == 4 {
							replacePlan()
						}
						return head, sig, err
					}
				}
				calls := 0
				observe := func(probe context.Context, prior upgradeReplayHistory, current upgradeInterruptedTail) error {
					calls++
					if _, ok := probe.Deadline(); !ok || probe.Err() != nil || calls != 1 || *c.reads != 4 {
						t.Fatal("expected a single bounded observation after both witnesses", calls, *c.reads)
					}
					if _, err := lockedUpgradeDataStamp(c.j.data); err != nil {
						t.Fatal("observation without DATA lock", err)
					}
					if prior.InstallReceiptSHA256 != c.f.b.FromReceiptSHA256 || !prior.PendingResolved || len(prior.Attempts) != 0 ||
						current.Reviewed != tail.Reviewed || current.Directory != tail.Directory || !maps.Equal(current.Records, tail.Records) {
						t.Fatal("unexpected observation history")
					}
					switch name {
					case "observer error":
						return os.ErrPermission
					case "cancel":
						cancel()
					case "unlock":
						journalOK(t, unix.Flock(int(c.j.data.Fd()), unix.LOCK_UN))
					case "replace journal":
						replacePlan()
					case "replace executable":
						if stage == "admission_closed" {
							replace(old, "old", 0555)
						} else {
							replace(target, "new", 0555)
						}
					}
					return nil
				}
				var original unix.Stat_t
				journalOK(t, unix.Lstat(old, &original))
				if name == "old replaced before review" {
					replace(old, "old", 0555)
				}
				releases := &interruptedReleases{opt: opt, stopped: observe, intentAgent: interruptedStamp(original)}
				got, forms, err := c.w.reviewInterruption(ctx, c.j.data, c.s, c.prior, c.rows, tail.Reviewed, string(upgradeJSON(t, tail.Proof)), nil, releases, false)
				if name == "stable" {
					if got != want || forms != nil || err != nil || calls != 1 || !releases.present {
						t.Fatalf("unexpected result %v, %v after %d calls", got, err, calls)
					}
					return
				}
				if name == "replace during witness" && *c.reads != 4 {
					t.Fatal("missing final witness observation")
				}
				expected := 1
				switch name {
				case "earlier", "later", "bad old", "bad target", "old replaced before review", "unissued", "replace during witness":
					expected = 0
				}
				if got != upgradeRetainUnknown || forms != nil || err != ErrRecoveryRequired || releases.present || calls != expected {
					t.Fatalf("expected refusal after %d calls, got %v, %v after %d calls", expected, got, err, calls)
				}
			})
		}
	}
}
