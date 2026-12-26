package serviceinstall

import (
	"bytes"
	"context"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func fixtureReopenLock(t *testing.T, data *os.File) *upgradeAgentLock {
	t.Helper()
	dir, err := os.Open(filepath.Join(data.Name(), "service-agent"))
	journalOK(t, err)
	defer dir.Close()
	path := filepath.Join(dir.Name(), "lock")
	journalOK(t, exclusive(path, nil, 0600))
	journalOK(t, os.Chown(path, int(UID), int(GID)))
	lock, err := pinUpgradeAgentLock(dir)
	journalOK(t, err)
	t.Cleanup(func() {
		if lock.held != nil {
			journalOK(t, lock.close())
		}
	})
	return lock
}

func TestUpgradeReopen(t *testing.T) {
	failure := map[string]int{
		"intent_sync": 1, "attempt_sync": 2, "pending_sync": 3,
		"stage_sync": 4, "state_sync": 5, "final_sync": 6,
	}
	for _, name := range []string{
		"stable", "lock_before_rename", "lock_between_syncs", "lock_after_rename", "wrong_prefix", "stale_snapshot", "stage_residue", "existing_marker", "ack_temp",
		"lost_authority", "late_authority", "racing_marker", "late_cancel",
		"intent_sync", "attempt_sync", "pending_sync", "stage_sync", "state_sync", "final_sync",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := newLockedCatalogFixture(t, "initial")
			data := c.j.data
			proof := upgradeHistoricalProof{c.f.e, c.f.now}
			records := upgradeRecords(t, c.f, upgradeReplayFixture().Attempts[1])
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(records["plan.json"], &plan) {
				t.Fatal("invalid fixture plan")
			}
			pair := upgradegrant.Pending{Authorization: plan.Binding.AuthorizationSHA256, Plan: hash([]byte(records["plan.json"]))}
			dir := filepath.Join(data.Name(), "service-upgrade", "0001-"+pair.Plan)
			journalOK(t, os.MkdirAll(dir, 0700))
			journalOK(t, exclusive(dir+"/plan.json", []byte(records["plan.json"]), 0600))
			for _, stage := range upgradegrant.CompletedStages() {
				if stage == "admission_reopen_intent" {
					break
				}
				file := stage + ".json"
				body := records[file]
				if stage == "helper_verified" && name == "wrong_prefix" {
					body = records["helper_started.json"]
				}
				journalOK(t, exclusive(dir+"/"+file, []byte(body), 0600))
			}
			stagePath := filepath.Join(data.Name(), terminalStageName)
			journalOK(t, os.Mkdir(stagePath, 0700))
			stageDir, err := os.Open(stagePath)
			journalOK(t, err)
			defer stageDir.Close()
			s, err := pinTerminalStage(data, stageDir)
			journalOK(t, err)
			before, err := scanUpgradeRecords(data)
			journalOK(t, err)
			pending := c.j.pending
			state := filepath.Dir(pending)
			intent := filepath.Join(dir, "admission_reopen_intent.json")
			staged := filepath.Join(stagePath, "marker")
			residue := filepath.Join(stagePath, "retain")
			tmp := filepath.Join(state, nodeHealthAckName+".tmp")
			sentinel := []byte("retain")
			switch name {
			case "stale_snapshot":
				path := filepath.Join(dir, "helper_verified.json")
				journalOK(t, exclusive(path+".new", []byte(records["helper_verified.json"]), 0600))
				journalOK(t, os.Rename(path+".new", path))
			case "stage_residue":
				journalOK(t, exclusive(residue, sentinel, 0600))
			case "existing_marker":
				journalOK(t, exclusive(pending, sentinel, 0400))
			case "ack_temp":
				journalOK(t, exclusive(tmp, sentinel, 0400))
			}
			expect := func(path string, want []byte) {
				t.Helper()
				if want == nil {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatal("unexpected file", filepath.Base(path), err)
					}
					return
				}
				got, err := os.ReadFile(path)
				journalOK(t, err)
				if !bytes.Equal(got, want) {
					t.Fatal("changed file", filepath.Base(path))
				}
			}
			var pins upgradeStartPins
			if name == "stable" {
				var saved stoppedUpgradeIdentity
				pins, saved = stoppedFixture(t, c.f.a.NodeID)
				pins.pending = pair
				raw := upgradeJSON(t, saved)
				defer clear(raw)
				idPath := filepath.Join(state, upgradeIdentityName)
				journalOK(t, exclusive(idPath, raw, 0600))
				journalOK(t, os.Chown(idPath, int(UID), int(GID)))
			}
			lock := fixtureReopenLock(t, data)
			other, err := os.Open(filepath.Join(state, "lock"))
			journalOK(t, err)
			defer other.Close()
			syncs := 0
			check := func(step context.Context) error {
				if step.Err() != nil || name == "lost_authority" || name == "late_authority" && syncs >= 2 {
					return ErrRecoveryRequired
				}
				return nil
			}
			order := []string{intent, dir, staged, stagePath, state, stagePath}
			syncFile := func(file *os.File) error {
				syncs++
				if syncs > len(order) {
					t.Fatal("too many syncs")
				}
				info, err := file.Stat()
				journalOK(t, err)
				want, err := os.Stat(order[syncs-1])
				journalOK(t, err)
				if !os.SameFile(info, want) {
					t.Fatal("wrong sync order", syncs)
				}
				if syncs <= 4 {
					expect(pending, nil)
				}
				if syncs <= 2 {
					expect(staged, nil)
				}
				if unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB) != unix.EWOULDBLOCK {
					t.Fatal("agent lock lost during reopen", syncs)
				}
				journalOK(t, file.Sync())
				if (name == "lock_before_rename" && syncs == 4) || (name == "lock_between_syncs" && syncs == 5) || (name == "lock_after_rename" && syncs == 6) {
					journalOK(t, unix.Flock(int(lock.held.Fd()), unix.LOCK_UN))
				}
				if syncs == failure[name] {
					return ErrRecoveryRequired
				}
				if name == "racing_marker" && syncs == 4 {
					journalOK(t, exclusive(pending, sentinel, 0400))
				}
				if name == "late_cancel" && syncs == 6 {
					cancel()
				}
				return nil
			}
			after, marker, err := recordUpgradeReopen(ctx, s, before, proof, plan, check, syncFile, lock)
			if name == "stable" {
				journalOK(t, err)
				if marker == nil || after == nil || !lock.matches(marker.state) {
					t.Fatal("missing handoff")
				}
				defer marker.close()
				pin, err := pinNodeStart(ctx, data, after, proof, plan)
				journalOK(t, err)
				defer pin.close()
				if marker.fileStamp != pin.marker.fileStamp || !bytes.Equal(marker.raw, upgradeJSON(t, pair)) {
					t.Fatal("wrong pending marker")
				}
				attempt, err := captureLockedUpgradeStart(ctx, data, pins, lock, func(context.Context) (nodeHealthBaseline, error) {
					if unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB) != unix.EWOULDBLOCK {
						t.Fatal("agent lock lost during baseline")
					}
					return nodeHealthBaseline{plan: pair.Plan, from: 1}, nil
				})
				journalOK(t, err)
				if attempt.beforeSequence != 17 || !lock.matches(marker.state) {
					t.Fatal("lost stopped sequence or agent lock")
				}
			} else if err != ErrRecoveryRequired || after != nil || marker != nil {
				t.Fatal("uncertain reopen returned a usable handoff", err)
			}
			count := failure[name]
			switch name {
			case "stable", "late_cancel", "lock_after_rename":
				count = 6
			case "lock_between_syncs":
				count = 5
			case "late_authority":
				count = 2
			case "racing_marker", "lock_before_rename":
				count = 4
			case "stage_residue":
				expect(residue, sentinel)
			case "ack_temp":
				expect(tmp, sentinel)
			}
			if syncs != count {
				t.Fatal("wrong durable prefix", syncs, count)
			}
			var wantIntent, wantStaged, wantPending []byte
			if syncs > 0 {
				wantIntent = []byte(records["admission_reopen_intent.json"])
			}
			if syncs == 3 || syncs == 4 {
				wantStaged = upgradeJSON(t, pair)
			}
			if syncs >= 5 {
				wantPending = upgradeJSON(t, pair)
			}
			if name == "existing_marker" || name == "racing_marker" {
				wantPending = sentinel
			}
			expect(intent, wantIntent)
			expect(staged, wantStaged)
			expect(pending, wantPending)
			expect(filepath.Join(dir, nodeStartedName), nil)
		})
	}
}

func TestReopenIdentity(t *testing.T) {
	base, saved := stoppedFixture(t, strings.Repeat("a", 32))
	for _, name := range []string{"stable", "shared_data", "busy", "missing_identity", "certificate", "revoked", "pending"} {
		t.Run(name, func(t *testing.T) {
			j := newUpgradeJournal(t, 0)
			journalOK(t, os.Chmod(j.data.Name(), 0700))
			state := filepath.Dir(j.pending)
			put := func(path string, body []byte) {
				journalOK(t, exclusive(path, body, 0600))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			lock := filepath.Join(state, "lock")
			put(lock, nil)
			pins := base
			if name != "missing_identity" {
				raw := upgradeJSON(t, saved)
				defer clear(raw)
				put(filepath.Join(state, upgradeIdentityName), raw)
			}
			other, err := os.Open(lock)
			journalOK(t, err)
			defer other.Close()
			compete := func() error { return unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
			switch name {
			case "shared_data":
				journalOK(t, os.Chmod(j.data.Name(), 0755))
			case "busy":
				journalOK(t, compete())
			case "certificate":
				pins.certificate[0] ^= 1
			case "revoked":
				put(filepath.Join(state, "revoked.json"), nil)
			case "pending":
				put(j.pending, nil)
			}
			id, held, err := pinReopenIdentity(t.Context(), j.data, pins)
			if name == "stable" {
				journalOK(t, err)
				if compete() != unix.EWOULDBLOCK {
					t.Fatal("identity lock released early")
				}
				journalOK(t, held.close())
				id.close()
			} else if err != ErrRecoveryRequired || id != nil {
				t.Fatal("accepted unusable agent", err)
			}
			journalOK(t, compete())
		})
	}
}
