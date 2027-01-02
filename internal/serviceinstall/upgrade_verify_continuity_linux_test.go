package serviceinstall

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifyRebootContinuity(t *testing.T) {
	const state = "/data/service-agent"
	const receipt = "/data/service-upgrade/0001-record/receipt.json"
	newScan := func(tick int64) *upgradeJournalSnapshot {
		j := &upgradeJournalSnapshot{stamps: map[string]upgradeJournalStamp{
			state: {Dev: 1, Ino: 2, Size: 128}, receipt: {Dev: 1, Ino: 4, Size: 2661},
		}}
		stamp := j.stamps[state]
		stamp.Changed.Sec = tick
		j.stamps[state] = stamp
		return j
	}
	for _, tc := range []struct {
		name   string
		calls  int
		accept bool
	}{
		{"stable", 1, true}, {"heartbeat", 2, true}, {"churn", 2, false},
		{"lost agent", 1, false}, {"wrong device", 1, false}, {"replacement", 1, false},
		{"receipt", 1, false}, {"receipt on retry", 2, false}, {"extra", 1, false},
		{"cancel", 1, false}, {"cancel on retry", 2, false}, {"read error", 1, false},
		{"health on retry", 2, false}, {"no scan", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			before := newScan(1)
			original := maps.Clone(before.stamps)
			calls := 0
			err := verifyRebootContinuity(ctx, before, state, func() (*upgradeJournalSnapshot, error) {
				calls++
				j := newScan(2)
				switch tc.name {
				case "stable":
					return newScan(1), nil
				case "churn":
					return newScan(int64(calls + 1)), nil
				case "lost agent":
					delete(j.stamps, state)
				case "wrong device":
					j.stamps[state] = upgradeJournalStamp{Dev: 3, Ino: 2}
				case "replacement":
					j.stamps[state] = upgradeJournalStamp{Dev: 1, Ino: 3}
				case "receipt", "receipt on retry":
					if calls == tc.calls {
						j.stamps[receipt] = upgradeJournalStamp{Dev: 1, Ino: 5, Size: 2661}
					}
				case "extra":
					j.stamps["extra"] = upgradeJournalStamp{Dev: 1, Ino: 6}
				case "cancel", "cancel on retry":
					if calls == tc.calls {
						cancel()
					}
				case "read error", "health on retry":
					if calls == tc.calls {
						return nil, ErrRecoveryRequired
					}
				case "no scan":
					return nil, nil
				}
				return j, nil
			})
			if calls != tc.calls || (err == nil) != tc.accept || err != nil && !errors.Is(err, ErrRecoveryRequired) || !maps.Equal(before.stamps, original) {
				t.Fatalf("observations=%d err=%v stamps=%v", calls, err, before.stamps)
			}
		})
	}
}

func TestVerifyRebootHeartbeatPersistence(t *testing.T) {
	for _, name := range []string{"heartbeat", "receipt replacement", "pending publication"} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeJournal(t, 1)
			state := filepath.Dir(f.pending)
			identity := filepath.Join(state, upgradeIdentityName)
			save := func(body string) {
				tmp := identity + ".tmp"
				journalOK(t, os.WriteFile(tmp, []byte(body), 0600))
				journalOK(t, os.Chown(tmp, int(UID), int(GID)))
				journalOK(t, os.Rename(tmp, identity))
			}
			save("first")
			before, err := scanUpgradeJournal(f.data, nil)
			journalOK(t, err)
			calls := 0
			err = verifyRebootContinuity(t.Context(), before, state, func() (*upgradeJournalSnapshot, error) {
				calls++
				if calls == 1 {
					// Observe a real directory timestamp change, including on
					// filesystems that assign one timestamp to a whole tick.
					deadline := time.Now().Add(time.Second)
					for {
						save("next")
						after, err := scanUpgradeJournal(f.data, nil)
						journalOK(t, err)
						if before.stamps[state] != after.stamps[state] {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("did not observe identity replacement")
						}
						time.Sleep(time.Millisecond)
					}
					switch name {
					case "receipt replacement":
						path := f.paths[0] + "/receipt.json"
						raw, err := os.ReadFile(path)
						journalOK(t, err)
						journalOK(t, os.WriteFile(path+".tmp", raw, 0600))
						journalOK(t, os.Rename(path+".tmp", path))
					case "pending publication":
						journalOK(t, os.WriteFile(f.pending, []byte("pending"), 0600))
					}
				}
				return scanUpgradeJournal(f.data, nil)
			})
			if name == "heartbeat" {
				if err != nil || calls != 2 {
					t.Fatalf("observations=%d err=%v", calls, err)
				}
			} else if err == nil || calls != 1 {
				t.Fatalf("unexpected retry or acceptance: observations=%d err=%v", calls, err)
			}
		})
	}
}
