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
	runNodeRecordCases(t, false, []string{
		"stable", "after_rollback", "preexisting", "missing_reopen", "broken_chain", "unauthorized",
		"wrong_root", "wrong_plan", "missing_pending", "wrong_pending", "stale_snapshot",
		"pending_exchange", "journal_exchange", "lost_lock", "canceled", "race_create",
		"file_sync", "directory_sync", "late_cancel", "late_pending", "late_journal", "late_record",
		"late_lock", "post_exchange",
	})
}

func TestNodeVerifiedRecord(t *testing.T) {
	runNodeRecordCases(t, true, []string{
		"stable", "after_rollback", "before_started", "started_sync", "started_exchange",
		"pending_exchange", "journal_exchange", "lost_lock", "canceled", "race_create",
		"file_sync", "directory_sync", "late_cancel", "late_pending", "late_journal",
		"late_started", "late_record", "late_lock", "post_started", "post_exchange",
	})
}

func runNodeRecordCases(t *testing.T, verified bool, names []string) {
	t.Helper()
	for _, name := range names {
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
			stage := started
			if verified {
				stage = "node_verified.json"
			}
			path := dir + "/" + stage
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
			checkRecord := func(path, want string) {
				t.Helper()
				if want == "" {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatalf("unexpected record %s: %v", path, err)
					}
					return
				}
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				var st unix.Stat_t
				journalOK(t, unix.Lstat(path, &st))
				if string(raw) != want || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
					t.Fatalf("wrong record bytes or metadata for %s", path)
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
					checkRecord(path, records[started])
				} else {
					checkRecord(path, "")
				}
				return
			}
			journalOK(t, err)
			defer func() { journalOK(t, r.close()) }()
			journalOK(t, r.verify(ctx))
			unlock := func() { journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN)) }
			appendStage := r.record
			if verified {
				appendStage = r.recordVerified
				startPath := dir + "/" + started
				switch name {
				case "before_started", "started_sync":
					wantStart := ""
					if name == "started_sync" {
						refuse(r.record(ctx, func(*os.File) error { return unix.EIO }))
						wantStart = records[started]
					}
					refuse(appendStage(ctx, func(*os.File) error {
						t.Fatal("synced verification without durable start")
						return unix.EIO
					}))
					checkRecord(startPath, wantStart)
					checkRecord(path, "")
					return
				}
				journalOK(t, r.record(ctx, (*os.File).Sync))
				checkRecord(startPath, records[started])
				defer checkRecord(startPath, records[started])
			}
			wantSyncs, want := 2, records[stage]
			switch name {
			case "started_exchange":
				wantSyncs, want = 0, ""
				exchange(started)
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
				checkRecord(path, want)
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
					case "late_started":
						exchange(started)
					case "late_record":
						exchange(stage)
					case "late_lock":
						unlock()
					}
				}
				return nil
			}
			err = appendStage(ctx, syncFile)
			if syncs != wantSyncs {
				t.Fatalf("got %d syncs, want %d", syncs, wantSyncs)
			}
			checkRecord(path, want)
			switch name {
			case "stable", "after_rollback", "post_started", "post_exchange":
				journalOK(t, err)
				journalOK(t, r.verify(ctx))
				refuse(appendStage(ctx, syncFile))
				journalOK(t, r.verify(ctx))
				switch name {
				case "post_started":
					exchange(started)
					refuse(r.verify(ctx))
				case "post_exchange":
					exchange(stage)
					refuse(r.verify(ctx))
				}
			default:
				refuse(err)
				refuse(r.verify(t.Context()))
				refuse(appendStage(t.Context(), syncFile))
			}
			checkRecord(path, want)
		})
	}
}
