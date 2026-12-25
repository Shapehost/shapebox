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

func TestHelperVerifiedRecord(t *testing.T) {
	for _, name := range []string{
		"stable", "wrong_prefix", "stale_snapshot", "existing_record", "stage_residue", "existing_marker", "ack_temp",
		"lost_authority", "late_authority", "record_sync", "attempt_sync", "record_replaced", "late_marker", "late_cancel", "lost_lock",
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
			attempt := "0001-" + hash([]byte(records["plan.json"]))
			dir := filepath.Join(data.Name(), "service-upgrade", attempt)
			journalOK(t, os.MkdirAll(dir, 0700))
			journalOK(t, exclusive(dir+"/plan.json", []byte(records["plan.json"]), 0600))
			for _, stage := range upgradegrant.CompletedStages() {
				if stage == "helper_verified" {
					break
				}
				file := stage + ".json"
				body := records[file]
				if stage == "helper_started" && name == "wrong_prefix" {
					body = records["swapped.json"]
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
			replace := func(file string) {
				t.Helper()
				path := filepath.Join(dir, file)
				journalOK(t, exclusive(path+".new", []byte(records[file]), 0600))
				journalOK(t, os.Rename(path+".new", path))
			}
			verified := filepath.Join(dir, "helper_verified.json")
			var retain string
			switch name {
			case "stale_snapshot":
				replace("helper_started.json")
			case "existing_record":
				retain = verified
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
				if syncs > 2 || file.Name() != []string{verified, dir}[syncs-1] {
					t.Fatal("wrong sync order", syncs)
				}
				journalOK(t, file.Sync())
				if syncs == 1 && name == "record_sync" {
					return ErrRecoveryRequired
				}
				if syncs == 2 {
					switch name {
					case "attempt_sync":
						return ErrRecoveryRequired
					case "late_cancel":
						cancel()
					case "record_replaced":
						replace("helper_verified.json")
					case "late_marker":
						retain = c.j.pending
						journalOK(t, exclusive(retain, []byte("retain"), 0600))
					case "lost_lock":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					}
				}
				return nil
			}
			after, err := recordHelperVerified(ctx, s, before, proof, plan, check, syncFile)
			if _, changed := before.records[attempt]["helper_verified.json"]; changed {
				t.Fatal("mutated authenticated prefix")
			}
			if name == "stable" {
				journalOK(t, err)
				current, err := scanUpgradeRecords(data)
				journalOK(t, err)
				if !reflect.DeepEqual(current, after) {
					t.Fatal("incorrect snapshot")
				}
				_, reopen, err := nextStartRecord(data, after, proof, plan, 9)
				journalOK(t, err)
				if string(reopen) != records["admission_reopen_intent.json"] {
					t.Fatal("incorrect successor")
				}
			} else if err != ErrRecoveryRequired || after != nil {
				t.Fatal("uncertain helper verification returned usable evidence", err)
			}
			want := 0
			switch name {
			case "stable", "late_authority", "attempt_sync", "record_replaced", "late_marker", "late_cancel", "lost_lock":
				want = 2
			case "record_sync":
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
				body, err := os.ReadFile(verified)
				journalOK(t, err)
				if string(body) != records["helper_verified.json"] {
					t.Fatal("wrong helper record")
				}
			} else if retain != verified {
				if _, err := os.Lstat(verified); !os.IsNotExist(err) {
					t.Fatal("unexpected helper record", err)
				}
			}
			for _, path := range []string{c.j.pending, filepath.Join(dir, "admission_reopen_intent.json")} {
				if path != retain {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatal("unexpected reopening", err)
					}
				}
			}
		})
	}
}
