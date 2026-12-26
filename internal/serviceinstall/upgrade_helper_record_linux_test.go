package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestUpgradeIntentRecord(t *testing.T) {
	testStoppedRecord(t, 0)
}

func TestStagedRecord(t *testing.T) {
	testStoppedRecord(t, 1)
}

func TestAdmissionClosedRecord(t *testing.T) {
	testStoppedRecord(t, 2)
}

func TestHelperQuiescentRecord(t *testing.T) {
	testStoppedRecord(t, 3)
}

func TestHelperStoppedRecord(t *testing.T) {
	testStoppedRecord(t, 4)
}

func TestSwapIntentRecord(t *testing.T) {
	testStoppedRecord(t, 5)
}

func TestSwappedRecord(t *testing.T) {
	testStoppedRecord(t, 6)
}

func TestHelperStartedRecord(t *testing.T) {
	testStoppedRecord(t, 7)
}

func TestHelperVerifiedRecord(t *testing.T) {
	testStoppedRecord(t, 8)
}

func testStoppedRecord(t *testing.T, next int) {
	t.Helper()
	write := recordHelperVerified
	switch next {
	case 0:
		write = recordUpgradeIntent
	case 1:
		write = recordStaged
	case 2:
		write = recordAdmissionClosed
	case 3:
		write = recordHelperQuiescent
	case 4:
		write = recordHelperStopped
	case 5:
		write = recordSwapIntent
	case 6:
		write = recordSwapped
	case 7:
		write = recordHelperStarted
	}
	stages := upgradegrant.CompletedStages()
	fileName := stages[next] + ".json"
	predecessor := "plan.json"
	if next > 0 {
		predecessor = stages[next-1] + ".json"
	}
	cases := []string{
		"stable", "wrong_prefix", "stale_snapshot", "existing_record", "stage_residue", "existing_marker", "ack_temp",
		"lost_authority", "late_authority", "record_sync", "attempt_sync", "record_replaced", "late_marker", "late_cancel", "lost_lock",
	}
	if next <= 2 {
		cases = append(cases, "heartbeat", "agent_replaced", "late_revocation")
	}
	if next == 2 {
		cases = append(cases, "agent_exclusion", "agent_unlock", "agent_downgrade")
	}
	for _, name := range cases {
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
			attempt := "0001-" + hash([]byte(records["plan.json"]))
			dir := filepath.Join(data.Name(), "service-upgrade", attempt)
			var settled *upgradeJournalSnapshot
			if next <= 2 && name == "stable" {
				var e error
				settled, e = scanUpgradeJournal(data, nil)
				journalOK(t, e)
			}
			journalOK(t, os.MkdirAll(dir, 0700))
			writePrefix := func(file string) {
				t.Helper()
				body := records[file]
				if file == predecessor && name == "wrong_prefix" {
					body = records[fileName]
				}
				journalOK(t, exclusive(dir+"/"+file, []byte(body), 0600))
			}
			writePrefix("plan.json")
			for _, stage := range stages[:next] {
				writePrefix(stage + ".json")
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
			if settled != nil {
				path := filepath.Join(data.Name(), "service-agent")
				original := settled.stamps[path]
				changed := original
				changed.Size++
				settled.stamps[path] = changed
				got, e := liveAdmissionPrefix(data, settled, proof, plan, next)
				if e != nil || !reflect.DeepEqual(got, before) || settled.stamps[path] != changed {
					t.Fatal("failed to preserve live directory pin", e)
				}
				changed.Ino++
				settled.stamps[path] = changed
				if _, e := liveAdmissionPrefix(data, settled, proof, plan, next); e == nil {
					t.Fatal("accepted replaced agent directory")
				}
				settled.stamps[path] = original
			}
			replace := func(file string) {
				t.Helper()
				path := filepath.Join(dir, file)
				journalOK(t, exclusive(path+".new", []byte(records[file]), 0600))
				journalOK(t, os.Rename(path+".new", path))
			}
			destination := filepath.Join(dir, fileName)
			var retain string
			switch name {
			case "stale_snapshot":
				replace(predecessor)
			case "existing_record":
				retain = destination
			case "stage_residue":
				retain = filepath.Join(stagePath, "residue")
			case "existing_marker":
				retain = c.j.pending
			case "ack_temp":
				retain = filepath.Join(filepath.Dir(c.j.pending), nodeHealthAckName+".tmp")
			}
			if retain != "" {
				journalOK(t, exclusive(retain, []byte("retain"), 0600))
			}
			syncs := 0
			check := func(step context.Context) error {
				if step.Err() != nil || name == "lost_authority" || name == "late_authority" && syncs == 2 {
					return ErrRecoveryRequired
				}
				return nil
			}
			syncFile := func(file *os.File) error {
				syncs++
				if syncs > 2 || file.Name() != []string{destination, dir}[syncs-1] {
					t.Fatal("wrong sync order", syncs)
				}
				journalOK(t, file.Sync())
				if syncs == 1 && name == "record_sync" {
					return ErrRecoveryRequired
				}
				if syncs == 2 {
					switch name {
					case "heartbeat":
						// Allow the filesystem timestamp to advance even on
						// kernels using a coarse clock for directory ctime.
						time.Sleep(20 * time.Millisecond)
						path := filepath.Join(filepath.Dir(c.j.pending), upgradeIdentityName)
						journalOK(t, exclusive(path+".new", []byte("updated"), 0600))
						journalOK(t, os.Chown(path+".new", int(UID), int(GID)))
						journalOK(t, os.Rename(path+".new", path))
					case "agent_replaced":
						state := filepath.Dir(c.j.pending)
						journalOK(t, os.Rename(state, state+".old"))
						journalOK(t, os.Mkdir(state, 0700))
						journalOK(t, os.Chown(state, int(UID), int(GID)))
					case "late_revocation":
						retain = filepath.Join(filepath.Dir(c.j.pending), "revoked.json")
						journalOK(t, exclusive(retain, []byte("retain"), 0600))
					case "attempt_sync":
						return ErrRecoveryRequired
					case "late_cancel":
						cancel()
					case "record_replaced":
						replace(fileName)
					case "late_marker":
						retain = c.j.pending
						journalOK(t, exclusive(retain, []byte("retain"), 0600))
					case "lost_lock":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					}
				}
				return nil
			}
			var release func()
			if name == "agent_exclusion" || name == "agent_unlock" || name == "agent_downgrade" {
				check, syncFile, release = admissionLockProbe(t, ctx, data, filepath.Dir(c.j.pending), c.f.a.NodeID, name, syncFile)
			}
			after, err := write(ctx, s, before, proof, plan, check, syncFile)
			if release != nil {
				release()
			}
			if _, changed := before.records[attempt][fileName]; changed {
				t.Fatal("mutated authenticated prefix")
			}
			if name == "stable" || name == "agent_exclusion" || next <= 1 && name == "heartbeat" {
				journalOK(t, err)
				current, err := scanUpgradeRecords(data)
				journalOK(t, err)
				if next <= 1 && settled != nil {
					prefix, e := liveAdmissionPrefix(data, settled, proof, plan, next+1)
					if e != nil || !reflect.DeepEqual(prefix, after) {
						t.Fatal("cannot carry journal snapshot into the next stage", e)
					}
				}
				if !reflect.DeepEqual(current, after) {
					t.Fatal("incorrect snapshot")
				}
				_, successor, err := nextStartRecord(data, after, proof, plan, next+1)
				journalOK(t, err)
				if string(successor) != records[stages[next+1]+".json"] {
					t.Fatal("incorrect successor")
				}
			} else if err != ErrRecoveryRequired || after != nil {
				t.Fatal("uncertain stage record returned usable evidence", err)
			}
			want := 0
			switch name {
			case "stable", "agent_exclusion", "agent_downgrade", "heartbeat", "agent_replaced", "late_revocation", "late_authority", "attempt_sync", "record_replaced", "late_marker", "late_cancel", "lost_lock":
				want = 2
			case "record_sync", "agent_unlock":
				want = 1
			}
			if syncs != want {
				t.Fatal("unexpected sync count", syncs, want)
			}
			if retain != "" {
				body, err := os.ReadFile(retain)
				journalOK(t, err)
				if string(body) != "retain" {
					t.Fatal("overwrote existing evidence")
				}
			}
			if want != 0 {
				body, err := os.ReadFile(destination)
				journalOK(t, err)
				if string(body) != records[fileName] {
					t.Fatal("wrong stage record")
				}
			} else if retain != destination {
				if _, err := os.Lstat(destination); !os.IsNotExist(err) {
					t.Fatal("unexpected stage record", err)
				}
			}
			for _, path := range []string{c.j.pending, filepath.Join(dir, stages[next+1]+".json")} {
				if path != retain {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatal("unexpected marker or successor", err)
					}
				}
			}
		})
	}
}

// Use a second open file description, as a competing agent would.
// Probe at both sides of each sync and once after the writer returns.
func admissionLockProbe(t *testing.T, ctx context.Context, data *os.File, state, node, name string, syncFile func(*os.File) error) (func(context.Context) error, func(*os.File) error, func()) {
	t.Helper()
	pins, saved := stoppedFixture(t, node)
	raw := upgradeJSON(t, saved)
	defer clear(raw)
	for file, body := range map[string][]byte{"lock": nil, upgradeIdentityName: raw} {
		path := filepath.Join(state, file)
		journalOK(t, exclusive(path, body, 0600))
		journalOK(t, os.Chown(path, int(UID), int(GID)))
	}
	identity, lock, e := pinReopenIdentity(ctx, data, pins)
	journalOK(t, e)
	t.Cleanup(identity.close)
	t.Cleanup(func() {
		if lock.held != nil {
			lock.close()
		}
	})
	other, e := os.OpenFile(filepath.Join(state, "lock"), os.O_RDWR, 0)
	journalOK(t, e)
	t.Cleanup(func() { other.Close() })
	compete := func() error { return unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
	excluded := func() {
		t.Helper()
		if err := compete(); err != unix.EWOULDBLOCK {
			t.Fatal("agent lock not exclusive", err)
		}
	}
	check := func(step context.Context) error {
		fresh, e := lockedReopenIdentity(step, data, pins, lock)
		if e != nil {
			return e
		}
		fresh.close()
		excluded()
		return nil
	}
	syncs := 0
	guarded := lock.syncAdmission(identity.state, func(file *os.File) error {
		excluded()
		journalOK(t, syncFile(file))
		syncs++
		excluded()
		if name == "agent_unlock" && syncs == 1 {
			journalOK(t, unix.Flock(int(lock.held.Fd()), unix.LOCK_UN))
		}
		if name == "agent_downgrade" && syncs == 2 {
			journalOK(t, unix.Flock(int(lock.held.Fd()), unix.LOCK_SH|unix.LOCK_NB))
		}
		return nil
	})
	release := func() {
		if name == "agent_exclusion" {
			journalOK(t, check(ctx))
		} else if !lock.lost {
			t.Fatal("loss of agent lock went undetected")
		}
		journalOK(t, lock.close())
		journalOK(t, compete())
	}
	return check, guarded, release
}
