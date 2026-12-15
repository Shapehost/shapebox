package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// Only fixture bytes cross the process boundary. The reader retains the
// independent publisher and witness inputs, never the writer's DATA lock.
type upgradeRestartInput struct {
	Records map[string]string
	Pending string
}

// This models a process exit after a synced whole or partial record. It
// does not simulate power loss, installed service execution or recovery.
func TestUpgradeInterruptedWriterExit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create agent-owned state")
	}
	const child = "SHAPEBOX_TEST_UPGRADE_WRITER"
	if os.Getenv(child) == "1" {
		var in upgradeRestartInput
		journalOK(t, json.NewDecoder(os.Stdin).Decode(&in))
		data, err := lockData(".")
		journalOK(t, err)
		defer data.Close() // deliberately bypassed by os.Exit
		dir := filepath.Join("service-upgrade", "0002-"+hash([]byte(in.Records["plan.json"])))
		journalOK(t, os.Mkdir(dir, 0700))
		syncDir := func(name string) {
			d, err := os.Open(name)
			journalOK(t, err)
			journalOK(t, d.Sync())
			journalOK(t, d.Close())
		}
		syncDir("service-upgrade")
		write := func(path, raw string, agent bool) {
			file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			journalOK(t, err)
			if agent {
				journalOK(t, file.Chmod(0400))
				journalOK(t, file.Chown(int(UID), int(GID)))
			}
			_, err = file.WriteString(raw)
			journalOK(t, err)
			journalOK(t, file.Sync())
			journalOK(t, file.Close())
			syncDir(filepath.Dir(path))
		}
		write(filepath.Join(dir, "plan.json"), in.Records["plan.json"], false)
		for _, stage := range upgradeReplayFixture().Attempts[1].Stages {
			file := stage + ".json"
			raw, ok := in.Records[file]
			if !ok {
				break
			}
			write(filepath.Join(dir, file), raw, false)
			if stage == "admission_reopen_intent" && in.Pending != "" {
				write(filepath.Join("service-agent", upgradeReportMarkerName), in.Pending, true)
			}
		}
		_, err = lockedUpgradeDataStamp(data)
		journalOK(t, err)
		os.Exit(73)
	}

	exe, err := os.Executable()
	journalOK(t, err)
	for i, stage := range upgradeReplayFixture().Attempts[1].Stages {
		for _, torn := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/torn-%t", stage, torn), func(t *testing.T) {
				c := newLockedCatalogFixture(t, "after rollback")
				_, tail := interruptedUpgradeFixture(t, c.f, i+1)
				input := upgradeRestartInput{Records: tail.Records}
				var want upgradeDisposition
				switch stage {
				case "intent":
					want = upgradeInspectStaging
				case "staged", "admission_closed":
					want = upgradeInspectAdmission
				case "helper_quiescent", "helper_stopped", "swap_intent", "swapped", "helper_started", "helper_verified":
					want = upgradeInspectBackups
				case "admission_reopen_intent":
					want = upgradeRetainReopened
				case "node_started", "node_verified", "completed":
					want = upgradeRetainReopened
					input.Pending = fmt.Sprintf(`{"authorization_sha256":%q,"plan_sha256":%q}`, c.f.b.AuthorizationSHA256, tail.Reviewed)
				default:
					t.Fatal("unreviewed phase", stage)
				}
				if torn {
					key := stage + ".json"
					raw := input.Records[key]
					input.Records[key] = raw[:len(raw)/2]
					want = upgradeRetainUnknown
				}
				root := c.j.data.Name()
				journalOK(t, c.j.data.Close())
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, exe, "-test.run=^TestUpgradeInterruptedWriterExit$")
				cmd.Dir = root
				cmd.Env = append(os.Environ(), child+"=1")
				cmd.Stdin = bytes.NewReader(upgradeJSON(t, input))
				output, err := cmd.CombinedOutput()
				if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 73 {
					t.Fatalf("writer did not exit while locked: %v %s", err, output)
				}
				data, err := lockData(root)
				journalOK(t, err)
				defer data.Close()
				before, err := scanInterruptedJournal(data)
				journalOK(t, err)
				if len(before.attempts) != 2 || !reflect.DeepEqual(before.records["0002-"+tail.Reviewed], input.Records) || before.pending != input.Pending {
					t.Fatal("restart did not observe the exact interrupted prefix")
				}
				got, err := c.w.reviewInterruptedLocked(t.Context(), data, c.s, c.prior, c.rows, tail.Reviewed, string(upgradeJSON(t, tail.Proof)))
				if got != want || (torn && err != ErrRecoveryRequired) || (!torn && (err != nil || *c.reads != 4)) {
					t.Fatalf("got %v, %v after %d reads, want %v", got, err, *c.reads, want)
				}
				if used, err := c.s.readJournal(t.Context(), data); used != nil || err != ErrRecoveryRequired {
					t.Fatal("restart allowed ordinary replay")
				}
				after, err := scanInterruptedJournal(data)
				journalOK(t, err)
				if !reflect.DeepEqual(before, after) {
					t.Fatal("restart review changed journal")
				}
			})
		}
	}
}
