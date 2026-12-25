package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// An ownership observation can block. Change the reviewed inputs in the
// last verify callback after the state read, before publication, a control
// write, inventory or the final return. The event can change without a local request.
func TestUpgradeFreezerBinding(t *testing.T) {
	for _, tc := range []struct {
		phase, change, writes string
	}{
		{"forward", "unchanged", "10"},
		{"publish", "request changed", ""},
		{"publish", "event changed", ""},
		{"publish", "grant expired", ""},
		{"publish", "DATA unlocked", ""},
		{"final", "request changed", "10"},
		{"final", "event changed", "10"},
		{"final", "intent replaced", "10"},
		{"final", "grant expired", "10"},
		{"freeze", "request changed", ""},
		{"freeze", "grant expired", ""},
		{"freeze", "intent replaced", ""},
		{"freeze", "journal replaced", ""},
		{"freeze", "DATA unlocked", ""},
		{"wait", "grant expired", "10"},
		{"thaw", "request changed", "1"},
		{"thaw", "grant expired", "10"},
		{"thaw", "intent replaced", "1"},
		{"thaw", "journal replaced", "1"},
		{"thaw", "DATA unlocked", "1"},
	} {
		t.Run(tc.phase+" "+tc.change, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "initial")
			_, tail := interruptedUpgradeFixture(t, c.f, 3)
			data := c.j.data
			authenticated, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			base, err := os.MkdirTemp("/run", "sb-control-")
			journalOK(t, err)
			defer os.RemoveAll(base)
			dir, err := os.Open(base)
			journalOK(t, err)
			defer dir.Close()
			helper := upgradeHelperProcess{8501, 10, c.f.e.Generation.HelperSHA256, upgradeJournalStamp{Dev: 1, Ino: 100, Changed: unix.Timespec{Sec: 123, Nsec: 456}, Size: 3}}
			now := c.f.now
			clock := func() time.Time { return now }
			published := false
			publish := func(context.Context) error {
				published = true
				writeInterruptedPrefix(t, c, "admission_closed")
				return nil
			}
			replace := func(path string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, os.WriteFile(path+".new", raw, 0600))
				journalOK(t, os.Rename(path+".new", path))
			}

			var writes string
			var requested, frozen, read, changed, inventory, drained, revalidated bool
			phase := "publish"
			control := upgradeFreezerControl{
				state: func() (bool, bool, error) {
					read = true
					return requested, frozen, nil
				},
				verify: func(ctx context.Context) error {
					journalOK(t, ctx.Err())
					if phase == tc.phase && read && !changed {
						changed = true
						switch tc.change {
						case "request changed":
							requested = !requested
						case "event changed":
							frozen = !frozen
						case "grant expired":
							now = c.f.a.ExpiresAt
						case "intent replaced":
							replace(filepath.Join(base, freezeIntentName))
						case "journal replaced":
							replace(filepath.Join(data.Name(), "service-upgrade", tail.Directory, "admission_closed.json"))
						case "DATA unlocked":
							journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
						}
					}
					return nil
				},
				write: func(freeze bool) error {
					if freeze {
						writes += "1"
						phase, read = "wait", false
					} else {
						writes += "0"
					}
					requested, frozen = freeze, freeze
					return nil
				},
			}
			w := control.window()
			// Isolate the last ownership check in thaw from the earlier owner
			// check, which has its own independent journal verification.
			freeze := w.freeze
			w.freeze = func(ctx context.Context) error {
				phase, read = "freeze", false
				return freeze(ctx)
			}
			thaw := w.thaw
			w.thaw = func(ctx context.Context) error {
				phase, read = "thaw", false
				return thaw(ctx)
			}
			w.check = func(context.Context) error { return nil }
			w.inventory = func(context.Context) error {
				if !requested || !frozen || inventory {
					t.Fatal("inventory outside frozen interval")
				}
				inventory = true
				return nil
			}
			w.drained = func(context.Context) error {
				if requested || frozen || drained {
					t.Fatal("unexpected drain")
				}
				drained = true
				return nil
			}
			w.revalidate = func(context.Context) error { phase, read = "final", false; revalidated = true; return nil }
			err = runForwardFreeze(t.Context(), data, dir, tail.Records["plan.json"], authenticated, c.f.e, helper, clock, publish, w)
			success := tc.change == "unchanged"
			wantDrain := success || tc.phase == "final"
			wantInventory := wantDrain || tc.phase == "thaw"
			if changed == success || writes != tc.writes || published != (tc.phase != "publish") ||
				inventory != wantInventory || drained != wantDrain || revalidated != wantDrain ||
				success && err != nil || !success && err != ErrRecoveryRequired {
				t.Fatalf("changed=%t published=%t writes=%q inventory=%t drained=%t revalidated=%t err=%v", changed, published, writes, inventory, drained, revalidated, err)
			}
		})
	}
}
