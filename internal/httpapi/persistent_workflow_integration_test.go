//go:build integration

package httpapi

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// Exercise the workflow's actual Python lifecycle checks against CLI output
// from the loopback API. Node observations are synthetic. No guest or browser.
func TestPersistentWorkflowLifecycleContract(t *testing.T) {
	bin := inventoryCLIPath(t)
	f, s, cert, _, existing, _, _, _ := coldRestartFixture(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	run := inventoryCLI(t, f, bin, root)
	run("login", "--email", "events-http@example.test", "--password-stdin")
	var template string
	if err = f.db.QueryRowContext(f.ctx, "SELECT template_id FROM machines WHERE id=$1", existing).Scan(&template); err != nil {
		t.Fatal(err)
	}

	// Keep the pre-existing machine in inventory throughout. Only the new
	// machine is stopped, restarted and deleted.
	var rows []json.RawMessage
	var machine string
	var cmd *machines.Command
	var report machines.RuntimeObservation
	for _, action := range []string{"create", "stop", "start", "delete"} {
		flag, target := "--machine", machine
		if action == "create" {
			flag, target = "--template", template
		}
		raw := run(action, "--project", f.project, flag, target, "--request", "workflow-"+action)
		rows = append(rows, raw)
		var operation string
		if action == "create" || action == "start" {
			cmd, err = s.NextCommand(f.ctx, cert)
			if err != nil || cmd == nil || cmd.MachineID == existing || (machine != "" && cmd.MachineID != machine) {
				t.Fatalf("%s: wrong launch: %v", action, err)
			}
			machine, operation = cmd.MachineID, cmd.OperationID
			if _, err = s.AckCommand(f.ctx, cert, operation, cmd.SHA256()); err != nil {
				t.Fatal(err)
			}
			report = terminalRuntimeReport(*cmd, "running", true)
			report.ReportKey = strings.Repeat("6", 32)
			if _, _, err = s.ObserveRuntime(f.ctx, cert, report); err != nil {
				t.Fatal(err)
			}
		} else {
			// Deleting a running machine admits a separate implicit stop. The
			// final inventory row must name deletion, not that stop or the start.
			stop, err := s.AuthorizeStop(f.ctx, cert, cmd.OperationID, cmd.SHA256())
			if err != nil {
				t.Fatal(err)
			}
			operation = stop.StopOperationID
			now := time.Now().UTC()
			report.ReportKey, report.ObservedAt = strings.Repeat("7", 32), now
			report.Status.State, report.Status.StoppedAt, report.Status.Evidence.CleanupVerified = "stopped", &now, true
			if _, _, err = s.ObserveRuntime(f.ctx, cert, report); err != nil {
				t.Fatal(err)
			}
			if _, _, err = s.CompleteStop(f.ctx, cert, machines.StopResult{StopOperationID: operation, CommandSHA256: cmd.SHA256(), Status: report.Status}); err != nil {
				t.Fatal(err)
			}
			if action == "delete" {
				del, err := s.AuthorizeDelete(f.ctx, cert, cmd.OperationID, cmd.SHA256())
				if err != nil {
					t.Fatal(err)
				}
				operation = del.DeleteOperationID
				r := hostruntime.DeleteReceipt{
					Version: 1, Scope: "persistent_linux_delete",
					OriginalOperationID: cmd.OperationID, DeleteOperationID: operation,
					CommandSHA256: cmd.SHA256(), ProfileSHA256: report.Status.ProfileSHA256,
					DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true,
				}
				if _, _, err = s.CompleteDelete(f.ctx, cert, r); err != nil {
					t.Fatal(err)
				}
			}
		}
		rows = append(rows, run("operation", "--project", f.project, "--operation", operation), run("machines", "--project", f.project))
	}
	run("logout")
	data, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	replay := exec.CommandContext(f.ctx, "python3", "-IB", "-c", `
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path('../../scripts/lab').resolve()))
from persistent_user_workflow import Workflow
rows = iter(json.load(sys.stdin))
class Replay(Workflow):
    def cli(self, action, args=()):
        return next(rows)
root, project, template, machine = sys.argv[1:]
run = Replay(dict(project_id=project, template_id=template, deadline_seconds=5,
                  vmctl_sha256='', browser_executor_sha256=''), Path(root))
run.machine = machine
first = next(rows)['machine']
assert first['id'] == machine and first['project_id'] == project and first['template_id'] == template
assert first['operation_id'] == first['current_operation_id']
run.confirm_lifecycle('create', first)
run.confirm_lifecycle('stop', first, next(rows)['stop'])
second = next(rows)['machine']
assert second['id'] == machine and second['project_id'] == project
assert second['operation_id'] == first['operation_id'] and second['generation'] == first['generation'] + 1
run.confirm_lifecycle('start', second)
run.confirm_lifecycle('delete', second, next(rows)['deletion'])
`, root, f.project, template, machine)
	replay.Stdin = bytes.NewReader(data)
	if out, err := replay.CombinedOutput(); err != nil {
		t.Fatalf("workflow replay: %v\n%s", err, out)
	}
}
