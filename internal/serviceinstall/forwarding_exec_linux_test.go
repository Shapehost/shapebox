//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestForwardingDrainCompletedExecRequiresStoppedOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	for _, change := range []string{"valid", "missing_result", "hash", "start", "missing_stop", "cleanup", "late_result", "symlink", "expired", "expired_after_stopped_retention", "expired_hash", "expired_time", "expired_output", "expired_missing_stop", "expired_future", "expired_after_stop", "expired_with_invalid_result"} {
		t.Run(change, func(t *testing.T) {
			dir, e := os.MkdirTemp("/run", "agents-cloud-exec-drain-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(dir)
			owner := filepath.Join(dir, "fleet", strings.Repeat("a", 32))
			execDir := filepath.Join(owner, "guest-exec")
			persistent := filepath.Join(owner, "persistent")
			if e = os.MkdirAll(execDir, 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.MkdirAll(persistent, 0700); e != nil {
				t.Fatal(e)
			}
			id, start := strings.Repeat("b", 32), strings.Repeat("c", 32)
			sha := strings.Repeat("d", 64)
			now := time.Now().UTC()
			began := now.Add(-time.Minute)
			ended := now.Add(time.Minute)
			stopped := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: start, CommandSHA256: sha, ProfileSHA256: sha, State: "stopped", StartedAt: began, StoppedAt: &ended, Evidence: hostruntime.Evidence{CleanupVerified: true}}
			if !stopped.ValidObservation() {
				t.Fatal("invalid stopped fixture")
			}
			intent := map[string]any{"version": 1, "exec_id": id, "command_sha256": sha, "start_operation_id": start, "started_at": now, "retain_until": now.Add(time.Hour)}
			exit := 0
			result := guestexec.Result{Version: 1, ExecID: id, CommandSHA256: sha, Status: "completed", ExitCode: &exit, StartedAt: now, CompletedAt: now.Add(time.Second)}
			switch change {
			case "hash":
				result.CommandSHA256 = strings.Repeat("e", 64)
			case "start":
				intent["start_operation_id"] = strings.Repeat("f", 32)
			case "cleanup":
				stopped.Evidence.CleanupVerified = false
			case "late_result":
				result.CompletedAt = ended.Add(time.Second)
			}
			write := func(path string, v any) {
				t.Helper()
				b, e := json.Marshal(v)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if strings.HasPrefix(change, "expired") {
				intent["started_at"] = now.Add(-2 * time.Hour)
				intent["retain_until"] = now.Add(-time.Hour)
				stopped.StartedAt = now.Add(-3 * time.Hour)
				expiry := guestexec.Result{Version: 1, ExecID: id, CommandSHA256: sha, Status: "rejected", ErrorCode: "result_expired", StartedAt: intent["started_at"].(time.Time), CompletedAt: intent["retain_until"].(time.Time)}
				switch change {
				case "expired_after_stopped_retention":
					ended = now.Add(-90 * time.Minute)
				case "expired_hash":
					expiry.CommandSHA256 = strings.Repeat("e", 64)
				case "expired_time":
					expiry.CompletedAt = expiry.CompletedAt.Add(time.Second)
				case "expired_output":
					expiry.Stdout = []byte("unexpected")
				case "expired_future":
					intent["retain_until"] = now.Add(time.Hour)
					expiry.CompletedAt = now.Add(time.Hour)
				case "expired_after_stop":
					ended = now.Add(-4 * time.Hour)
				}
				write(filepath.Join(execDir, id+".expired.json"), expiry)
			}
			write(filepath.Join(execDir, id+".intent.json"), intent)
			if change != "missing_result" && (!strings.HasPrefix(change, "expired") || change == "expired_with_invalid_result") {
				write(filepath.Join(execDir, id+".result.json"), result)
			}
			if change != "missing_stop" && change != "expired_missing_stop" {
				write(filepath.Join(persistent, start+".stopped.json"), stopped)
			}
			if change == "symlink" {
				p := filepath.Join(execDir, id+".result.json")
				if e = os.Rename(p, p+".other"); e != nil {
					t.Fatal(e)
				}
				if e = os.Symlink(p+".other", p); e != nil {
					t.Fatal(e)
				}
			}
			e = drainedWorkspace(context.Background(), dir)
			if (e == nil) != (change == "valid" || change == "expired" || change == "expired_after_stopped_retention") {
				t.Fatalf("case %s accepted=%v", change, e == nil)
			}
		})
	}
}

func TestForwardingDrainDoesNotSkipUnfinishedModernLineage(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	dir, e := os.MkdirTemp("/run", "agents-cloud-lineage-drain-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	lineage := filepath.Join(dir, "persistent-lineage")
	if e = os.Mkdir(lineage, 0700); e != nil {
		t.Fatal(e)
	}
	if e = drainedWorkspace(context.Background(), dir); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(lineage, strings.Repeat("a", 32)+".intent.json"), []byte(`{}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e = drainedWorkspace(context.Background(), dir); e == nil {
		t.Fatal("unfinished modern lineage skipped")
	}
}

func TestForwardingDrainDoesNotSkipUnfinishedShutdown(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	dir, e := os.MkdirTemp("/run", "agents-cloud-shutdown-drain-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	shutdown := filepath.Join(dir, "persistent-shutdown")
	if e = os.Mkdir(shutdown, 0700); e != nil {
		t.Fatal(e)
	}
	if e = drainedWorkspace(context.Background(), dir); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(shutdown, strings.Repeat("a", 32)+".intent.json"), []byte(`{}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e = drainedWorkspace(context.Background(), dir); e == nil {
		t.Fatal("unfinished shutdown skipped")
	}
}
