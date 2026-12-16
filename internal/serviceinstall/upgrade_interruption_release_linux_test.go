package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeInterruptionRelease(t *testing.T) {
	for _, tc := range []struct {
		name, stage string
		want        upgradeDisposition
	}{
		{"before target", "intent", upgradeInspectStaging},
		{"before record", "intent", upgradeInspectStaging},
		{"staged", "staged", upgradeInspectAdmission},
		{"swapping", "swap_intent", upgradeInspectBackups},
		{"reopen", "admission_reopen_intent", upgradeRetainReopened},
		{"missing target", "staged", upgradeRetainUnknown},
		{"empty target", "intent", upgradeRetainUnknown},
		{"partial target", "intent", upgradeRetainUnknown},
		{"wrong bytes", "staged", upgradeRetainUnknown},
		{"wrong old", "staged", upgradeRetainUnknown},
		{"missing old", "intent", upgradeRetainUnknown},
		{"extra", "staged", upgradeRetainUnknown},
		{"wrong mode", "staged", upgradeRetainUnknown},
		{"wrong owner", "staged", upgradeRetainUnknown},
		{"hardlink", "staged", upgradeRetainUnknown},
		{"symlink", "staged", upgradeRetainUnknown},
		{"fifo", "staged", upgradeRetainUnknown},
		{"detached opt", "staged", upgradeRetainUnknown},
		{"identical replacement", "staged", upgradeRetainUnknown},
		{"late target", "intent", upgradeRetainUnknown},
		{"unissued", "staged", upgradeRetainUnknown},
		{"lock lost", "staged", upgradeRetainUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "initial")
			tail := writeInterruptedPrefix(t, c, tc.stage)
			opt := upgradeFixtureOpt(t)
			releases := filepath.Join(opt.Name(), filepath.Base(releaseRoot), "releases")
			old := filepath.Join(releases, c.f.e.Installed.Agent.SHA256)
			target := filepath.Join(releases, c.f.b.TargetAgentSHA256)
			agent := filepath.Join(target, "node-agent")
			if tc.name != "missing old" {
				upgradeFixtureReleaseDir(t, old)
				body := "old"
				if tc.name == "wrong old" {
					body = "bad"
				}
				journalOK(t, exclusive(filepath.Join(old, "node-agent"), []byte(body), 0555))
			}
			stage := func() {
				upgradeFixtureReleaseDir(t, target)
				body := "new"
				switch tc.name {
				case "partial target":
					body = "ne"
				case "wrong bytes":
					body = "bad"
				case "empty target":
					return
				case "fifo":
					journalOK(t, unix.Mkfifo(agent, 0555))
					return
				case "symlink":
					journalOK(t, os.Symlink(filepath.Join(old, "node-agent"), agent))
					return
				}
				journalOK(t, exclusive(agent, []byte(body), 0555))
			}
			switch tc.name {
			case "before target", "late target", "missing target":
			default:
				stage()
			}
			switch tc.name {
			case "extra":
				journalOK(t, os.WriteFile(agent+".new", nil, 0600))
			case "wrong mode":
				journalOK(t, os.Chmod(agent, 0755))
			case "wrong owner":
				journalOK(t, os.Chown(agent, int(UID), 0))
			case "hardlink":
				journalOK(t, os.Link(agent, filepath.Join(releases, "copy")))
			case "unissued":
				c.rows = nil
			}
			fetch := c.w.Fetch
			c.w.Fetch = func(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				h, sig, err := fetch(ctx, node, install, nonce)
				if *c.reads == 4 {
					switch tc.name {
					case "identical replacement":
						journalOK(t, exclusive(agent+".new", []byte("new"), 0555))
						journalOK(t, os.Rename(agent+".new", agent))
					case "late target":
						stage()
					case "detached opt":
						journalOK(t, os.Rename(opt.Name(), opt.Name()+".detached"))
						journalOK(t, os.Mkdir(opt.Name(), 0700))
					case "lock lost":
						journalOK(t, unix.Flock(int(c.j.data.Fd()), unix.LOCK_UN))
					}
				}
				return h, sig, err
			}
			before, err := scanInterruptedJournal(c.j.data)
			journalOK(t, err)
			got, present, err := c.w.reviewInterruptedReleasesLocked(t.Context(), c.j.data, opt, c.s, c.prior, c.rows, tail.Reviewed, string(upgradeJSON(t, tail.Proof)))
			if got != tc.want || present != (tc.want != upgradeRetainUnknown && tc.name != "before target") ||
				(tc.want == upgradeRetainUnknown && err != ErrRecoveryRequired) || (tc.want != upgradeRetainUnknown && err != nil) {
				t.Fatalf("got %v, present=%t, err=%v after %d reads", got, present, err, *c.reads)
			}
			switch tc.name {
			case "identical replacement", "late target", "detached opt", "lock lost", "wrong old", "wrong bytes":
				if *c.reads != 4 {
					t.Fatal("did not reach second challenge")
				}
			}
			after, err := scanInterruptedJournal(c.j.data)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("journal changed")
			}
		})
	}
}
