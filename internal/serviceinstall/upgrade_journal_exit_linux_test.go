package serviceinstall

import (
	"bytes"
	"context"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const journalExitChild = "SHAPEBOX_TEST_JOURNAL_EXIT"

func killJournalWriter(t *testing.T, root string, input journalExitInput) {
	t.Helper()
	exe, err := os.Executable()
	journalOK(t, err)
	ready, signal, err := os.Pipe()
	journalOK(t, err)
	defer ready.Close()
	defer signal.Close()
	block, release, err := os.Pipe()
	journalOK(t, err)
	defer block.Close()
	defer release.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestUpgradeJournalProcessDeath$")
	cmd.Dir = root
	cmd.Env = []string{journalExitChild + "=1"}
	cmd.Stdin = bytes.NewReader(upgradeJSON(t, input))
	cmd.ExtraFiles = []*os.File{signal, block}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	journalOK(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
		if t.Failed() {
			t.Log(output.String())
		}
	}()
	journalOK(t, signal.Close())
	journalOK(t, block.Close())
	var b [1]byte
	if _, err := io.ReadFull(ready, b[:]); err != nil || b[0] != 'R' {
		t.Fatalf("writer missed boundary: %v", err)
	}
	if other, err := lockData(root); err == nil {
		other.Close()
		t.Fatal("second installer acquired DATA while writer paused")
	}
	var other *os.File
	if input.Reopen != nil {
		other, err = os.Open(filepath.Join(root, "service-agent", "lock"))
		journalOK(t, err)
		defer other.Close()
		if syscall.Flock(int(other.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != syscall.EWOULDBLOCK {
			t.Fatal("writer lost exclusive agent lock")
		}
	}
	journalOK(t, cmd.Process.Kill())
	err = cmd.Wait()
	if exit, ok := err.(*exec.ExitError); !ok || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatalf("unexpected writer exit: %v, context %v", err, ctx.Err())
	}
	if other != nil {
		journalOK(t, syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	}
}

// Process death leaves the kernel page cache intact. These checks cover
// visibility, lock release and replay refusal, not power-loss durability.
func TestUpgradeJournalProcessDeath(t *testing.T) {
	if os.Getenv(journalExitChild) == "1" {
		runJournalExitWriter(t)
		return
	}
	stages := upgradeReplayFixture().Attempts[1].Stages
	type rollbackCase struct {
		count   int
		outcome string
	}
	rollbackCases := map[string]rollbackCase{
		"rollback_swap": {6, ""}, "rollback_swapped": {7, ""}, "rollback_helper": {8, ""}, "rollback_verified": {9, ""},
		"swap_restored": {6, "rolled_back"}, "swap_failed": {6, "rollback_failed"},
		"helper_restored": {8, "rolled_back"}, "helper_failed": {8, "rollback_failed"},
	}
	cases := append(append([]string{"plan"}, stages...), "receipt", "pending")
	for name := range rollbackCases {
		cases = append(cases, name)
	}
	for _, stage := range cases {
		boundaries := []string{"before", "written", "file_sync", "dir_sync"}
		if stage == "pending" {
			boundaries = []string{"written", "file_sync", "stage_sync", "renamed", "state_sync", "final_sync"}
		}
		for _, boundary := range boundaries {
			t.Run(stage+"/"+boundary, func(t *testing.T) {
				rb, rollback := rollbackCases[stage]
				var c lockedCatalogFixture
				if rb.outcome != "" {
					c = newLegacyLockedCatalogFixture(t)
				} else {
					c = newLockedCatalogFixture(t, "initial")
				}
				root := c.j.data.Name()
				full := upgradeRecords(t, c.f, upgradeReplayFixture().Attempts[1])
				file := stage + ".json"
				n := 0
				switch {
				case stage == "plan":
				case stage == "pending":
					n = 9 // Through helper_verified. The child appends the reopen intent.
					file = "admission_reopen_intent.json"
				case rollback:
					n = rb.count
				default:
					for n < len(stages) && stages[n] != stage {
						n++
					}
				}
				prior, tail := interruptedUpgradeFixture(t, c.f, n)
				if stage == "plan" {
					delete(tail.Records, file)
				}
				if rollback {
					addRollbackIntent(t, tail, stages[n-1])
					journalOK(t, checkUpgradeRollbackIntent(prior, tail))
					if rb.outcome == "" {
						file = "rollback_intent.json"
						full[file] = tail.Records[file]
						delete(tail.Records, file)
					} else {
						file = "receipt.json"
						full[file] = rollbackExitReceipt(t, c.f, tail, n, rb.outcome)
					}
				}
				if full[file] == "" {
					t.Fatal("missing record")
				}
				dir := filepath.Join(root, "service-upgrade", tail.Directory)
				journalOK(t, os.MkdirAll(dir, 0700))
				for name, raw := range tail.Records {
					journalOK(t, exclusive(filepath.Join(dir, name), []byte(raw), 0600))
				}
				pending := ""
				pair := upgradegrant.Pending{Authorization: c.f.b.AuthorizationSHA256, Plan: tail.Reviewed}
				if n >= 10 {
					pending = string(upgradeJSON(t, pair))
					journalOK(t, exclusive(c.j.pending, []byte(pending), 0400))
					journalOK(t, os.Chown(c.j.pending, int(UID), int(GID)))
				}
				input := journalExitInput{File: file, Raw: full[file], Boundary: boundary}
				if stage == "pending" {
					journalOK(t, os.Mkdir(filepath.Join(root, terminalStageName), 0700))
					input = journalExitInput{Reopen: &tail.Proof, Boundary: boundary}
				}
				journalOK(t, c.j.data.Close())
				killJournalWriter(t, root, input)
				data, err := lockData(root)
				journalOK(t, err)
				defer data.Close()
				if stage == "pending" {
					pending = checkMarkerExit(t, root, boundary, upgradeJSON(t, pair))
				}
				before, err := scanInterruptedJournal(data)
				journalOK(t, err)
				if boundary != "before" {
					tail.Records[file] = full[file]
				}
				if len(before.attempts) != 1 || before.attempts[0] != tail.Directory || !maps.Equal(before.records[tail.Directory], tail.Records) || before.pending != pending {
					t.Fatal("unexpected journal after restart")
				}
				tail.Records = before.records[tail.Directory]
				want := upgradeRetainUnknown
				switch {
				case stage == "pending":
					// Even before the rename, the durable intent excludes rollback.
					want = upgradeRetainReopened
				case rb.outcome != "" && boundary != "before":
					if checkUpgradeRollbackIntent(prior, tail) != ErrRecoveryRequired {
						t.Fatal("terminal receipt treated as unfinished intent")
					}
					checkRollbackExitReceipt(t, tail, rb.outcome)
				case rollback && (rb.outcome != "" || boundary != "before"):
					journalOK(t, checkUpgradeRollbackIntent(prior, tail))
				case len(tail.Records) <= 1 || tail.Records["receipt.json"] != "":
				// No intent, or a compact receipt without a new witnessed head.
				case len(tail.Records) == 2:
					want = upgradeInspectStaging
				case len(tail.Records) <= 4:
					want = upgradeInspectAdmission
				case len(tail.Records) <= 10:
					want = upgradeInspectBackups
				default:
					want = upgradeRetainReopened
				}
				got, err := c.w.reviewInterruptedLocked(t.Context(), data, c.s, c.prior, c.rows, tail.Reviewed, string(upgradeJSON(t, tail.Proof)))
				if got != want || (want == upgradeRetainUnknown && err != ErrRecoveryRequired) || (want != upgradeRetainUnknown && (err != nil || *c.reads != 4)) {
					t.Fatalf("got %v, %v with %d reads, want %v", got, err, *c.reads, want)
				}
				if used, err := c.s.readJournal(t.Context(), data); used != nil || err != ErrRecoveryRequired {
					t.Fatal("ordinary replay accepted interrupted journal")
				}
				after, err := scanInterruptedJournal(data)
				journalOK(t, err)
				if stage == "pending" {
					checkMarkerExit(t, root, boundary, upgradeJSON(t, pair))
				}
				if !reflect.DeepEqual(before, after) {
					t.Fatal("review changed journal")
				}
			})
		}
	}
}

// The journal reader observes only the live marker. Also require the exact
// staging inventory, including absence of a stale second link after rename.
func checkMarkerExit(t *testing.T, root, boundary string, raw []byte) string {
	t.Helper()
	stage := filepath.Join(root, terminalStageName)
	entries, err := os.ReadDir(stage)
	journalOK(t, err)
	switch boundary {
	case "written", "file_sync", "stage_sync":
		if len(entries) != 1 || entries[0].Name() != "marker" {
			t.Fatal("missing or unexpected staged evidence")
		}
		dir, err := os.Open(stage)
		journalOK(t, err)
		defer dir.Close()
		file, err := os.Open(filepath.Join(stage, "marker"))
		journalOK(t, err)
		defer file.Close()
		if !terminalFileMatches(dir, "marker", file, raw) {
			t.Fatal("wrong staged marker")
		}
		return ""
	case "renamed", "state_sync", "final_sync":
		if len(entries) != 0 {
			t.Fatal("staged evidence remained after publication")
		}
		return string(raw)
	default:
		t.Fatal("unknown marker boundary")
		return ""
	}
}
