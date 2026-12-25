package serviceinstall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestNodeStartRecord(t *testing.T) {
	for _, name := range []string{
		"stable", "after_rollback", "preexisting", "missing_reopen", "broken_chain", "unauthorized",
		"wrong_root", "wrong_plan", "missing_pending", "wrong_pending", "stale_snapshot",
		"pending_exchange", "journal_exchange", "lost_lock", "canceled", "race_create",
		"file_sync", "directory_sync", "late_cancel", "late_pending", "late_journal", "late_record",
		"late_lock", "post_exchange",
	} {
		t.Run(name, func(t *testing.T) {
			history := "initial"
			if name == "after_rollback" {
				history = "after rollback"
			}
			c := newLockedCatalogFixture(t, history)
			j := c.j
			if name == "unauthorized" {
				c.f.a.UpgradeAllowed = false
			}
			records := upgradeRecords(t, c.f, upgradeReplayFixture().Attempts[1])
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(records["plan.json"], &plan) {
				t.Fatal("invalid fixture plan")
			}
			proof := upgradeHistoricalProof{c.f.e, c.f.now}
			digest := hash([]byte(records["plan.json"]))
			dir := fmt.Sprintf("%s/service-upgrade/%04d-%s", j.data.Name(), len(c.f.e.Consumed)+1, digest)
			journalOK(t, os.MkdirAll(dir, 0700))
			journalOK(t, exclusive(dir+"/plan.json", []byte(records["plan.json"]), 0600))
			const reopen = "admission_reopen_intent.json"
			if name == "broken_chain" {
				var stage upgradeJournalStage
				if !canonicalUpgradeRecord(records[reopen], &stage) {
					t.Fatal("invalid fixture stage")
				}
				stage.PreviousSHA256 = digest
				records[reopen] = string(upgradeJSON(t, stage))
			}
			for _, stage := range upgradegrant.CompletedStages() {
				file := stage + ".json"
				if stage == "node_started" || (name == "missing_reopen" && file == reopen) {
					break
				}
				journalOK(t, exclusive(dir+"/"+file, []byte(records[file]), 0600))
			}
			pending := upgradegrant.Pending{Authorization: plan.Binding.AuthorizationSHA256, Plan: digest}
			if name == "wrong_pending" {
				pending.Plan = hash([]byte("other plan"))
			}
			writeMarker := func(path string) {
				t.Helper()
				journalOK(t, exclusive(path, upgradeJSON(t, pending), 0400))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			if name != "missing_pending" {
				writeMarker(j.pending)
			}
			const started = "node_started.json"
			path := dir + "/" + started
			if name == "preexisting" {
				journalOK(t, exclusive(path, []byte(records[started]), 0600))
			}
			snapshot, err := scanUpgradeRecords(j.data)
			journalOK(t, err)
			exchange := func(file string) {
				t.Helper()
				dst := dir + "/" + file
				if file == j.pending {
					dst = j.pending
					writeMarker(dst + ".new")
				} else {
					journalOK(t, exclusive(dst+".new", []byte(records[file]), 0600))
				}
				journalOK(t, os.Rename(dst+".new", dst))
			}
			checkRecord := func(want string) {
				t.Helper()
				if want == "" {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatalf("unexpected start record: %v", err)
					}
					return
				}
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				var st unix.Stat_t
				journalOK(t, unix.Lstat(path, &st))
				if string(raw) != want || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
					t.Fatal("wrong node start record bytes or metadata")
				}
			}
			refuse := func(err error) {
				t.Helper()
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("expected recovery refusal, got %v", err)
				}
			}
			switch name {
			case "wrong_root":
				proof.Host.DataInode++
			case "wrong_plan":
				plan.Binding.AuthorizationSHA256 = hash([]byte("other authorization"))
			case "stale_snapshot":
				exchange(reopen)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r, err := pinNodeStart(ctx, j.data, snapshot, proof, plan)
			switch name {
			case "preexisting", "missing_reopen", "broken_chain", "unauthorized", "wrong_root", "wrong_plan",
				"missing_pending", "wrong_pending", "stale_snapshot":
				refuse(err)
				if r != nil {
					t.Fatal("refusal returned live record")
				}
				if name == "preexisting" {
					checkRecord(records[started])
				} else {
					checkRecord("")
				}
				return
			}
			journalOK(t, err)
			defer func() { journalOK(t, r.close()) }()
			journalOK(t, r.verify(ctx))
			unlock := func() { journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN)) }
			wantSyncs, want := 2, records[started]
			switch name {
			case "pending_exchange", "journal_exchange", "lost_lock", "canceled", "race_create":
				wantSyncs, want = 0, ""
				switch name {
				case "pending_exchange":
					exchange(j.pending)
				case "journal_exchange":
					exchange(reopen)
				case "lost_lock":
					unlock()
				case "canceled":
					cancel()
				case "race_create":
					want = "other writer"
					journalOK(t, exclusive(path, []byte(want), 0600))
				}
			case "file_sync":
				wantSyncs = 1
			}
			syncs := 0
			syncFile := func(f *os.File) error {
				syncs++
				target := path
				if syncs == 2 {
					target = dir
				}
				got, err := f.Stat()
				journalOK(t, err)
				expected, err := os.Stat(target)
				journalOK(t, err)
				if syncs > wantSyncs || !os.SameFile(got, expected) {
					t.Fatalf("unexpected sync %d of %s", syncs, f.Name())
				}
				checkRecord(want)
				if name == "file_sync" || (syncs == 2 && name == "directory_sync") {
					return unix.EIO
				}
				journalOK(t, f.Sync())
				if syncs == 2 {
					switch name {
					case "late_cancel":
						cancel()
					case "late_pending":
						exchange(j.pending)
					case "late_journal":
						exchange(reopen)
					case "late_record":
						exchange(started)
					case "late_lock":
						unlock()
					}
				}
				return nil
			}
			err = r.record(ctx, syncFile)
			if syncs != wantSyncs {
				t.Fatalf("got %d syncs, want %d", syncs, wantSyncs)
			}
			checkRecord(want)
			switch name {
			case "stable", "after_rollback", "post_exchange":
				journalOK(t, err)
				journalOK(t, r.verify(ctx))
				refuse(r.record(ctx, syncFile))
				journalOK(t, r.verify(ctx))
				if name == "post_exchange" {
					exchange(started)
					refuse(r.verify(ctx))
				}
			default:
				refuse(err)
				refuse(r.verify(t.Context()))
				refuse(r.record(t.Context(), syncFile))
			}
			checkRecord(want)
		})
	}
}
