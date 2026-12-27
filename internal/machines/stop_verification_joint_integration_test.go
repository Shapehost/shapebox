//go:build integration

package machines

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Only the test supervisor can launch this fixture. PostgreSQL, the enrolled
// certificate and the signing key stay in this process.
func TestStopVerificationJointApproval(t *testing.T) {
	child := os.Getenv("SHAPEBOX_TEST_STOP_CHILD")
	if child == "" {
		t.Skip("requires isolated Linux stop verification fixture")
	}
	if !filepath.IsAbs(child) {
		t.Fatal("expected absolute fixture path")
	}
	for _, scenario := range []string{"verified", "published", "completed", "interrupted_work", "failed_route_sync", "rollback_before_ack", "lost_commit_ack", "exit_after_work", "exit_after_intent", "exit_after_terminal"} {
		t.Run(scenario, func(t *testing.T) { runStopVerificationJoint(t, child, scenario) })
	}
}

func runStopVerificationJoint(t *testing.T, child, scenario string) {
	t.Helper()
	childScenario := scenario
	missingAck := scenario == "rollback_before_ack" || scenario == "lost_commit_ack"
	if missingAck {
		childScenario = "verified"
	}
	exitCode := map[string]int{"exit_after_work": 83, "exit_after_intent": 84, "exit_after_terminal": 85}[scenario]
	want := strings.ToUpper(childScenario)
	if scenario == "completed" {
		want = "PUBLISHED"
	}
	store, db, parent, cert, c := observationFixture(t)
	auditSigner(t, store)
	running := runtimeReport(c, "running", true)
	var stop StopRequest
	var terminal hostruntime.PersistentStatus
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, child)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + filepath.Dir(child)}
	cmd.WaitDelay = 3 * time.Second
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if cmd.ProcessState == nil {
			force := time.AfterFunc(3*time.Second, cancel)
			defer force.Stop()
			cmd.Wait()
		}
	}()
	closeIO := context.AfterFunc(ctx, func() { in.Close(); out.Close() })
	defer closeIO()
	send := json.NewEncoder(in)
	public := store.signer.PublicKey()
	if err = send.Encode(struct {
		Node, Generation, Start, Command, Boot, Public string
		Scenario                                       string
	}{
		c.NodeID, c.NodeGeneration, c.OperationID, c.SHA256(), running.Status.GuestBootID, public, childScenario,
	}); err != nil {
		t.Fatal(err)
	}
	// The guest fixture assigns its own epoch. Recompute the request digest
	// independently instead of trusting a value echoed by the helper.
	shutdown := guestprotocol.ShutdownRequest{Version: 1, StartOperationID: c.OperationID, StartCommandSHA256: c.SHA256(),
		GuestBootID: running.Status.GuestBootID, AgentEpoch: strings.Repeat("e", 32)}
	limited := &io.LimitedReader{R: out, N: 64 << 10}
	lines := bufio.NewScanner(limited)
	approved, observed, passed := false, false, false
	exitBoundary := false
	var workspace, terminalPin string
	for lines.Scan() {
		line := lines.Text()
		switch {
		case strings.HasPrefix(line, "RUNNING "):
			// Admit only the original status emitted by the isolated manager.
			if stop.OperationID != "" || approved {
				t.Fatal("duplicate running observation")
			}
			var status hostruntime.PersistentStatus
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "RUNNING ")), &status) != nil || status.State != "running" || status.GuestBootID != shutdown.GuestBootID || !status.ValidObservation() {
				t.Fatal("invalid running status")
			}
			canonical, marshalErr := json.Marshal(status)
			if marshalErr != nil || !bytes.Equal(canonical, []byte(strings.TrimPrefix(line, "RUNNING "))) {
				t.Fatal("noncanonical running status")
			}
			running.Status = status
			running.ObservedAt = time.Now().UTC()
			var replay bool
			if result, replay, err := store.ObserveRuntime(ctx, cert, running); err != nil || replay || !result.Applied {
				t.Fatal("running observation", err)
			}
			stop, replay, err = store.Stop(ctx, "operator", "project", c.MachineID, "joint-stop")
			if err != nil || replay {
				t.Fatal("stop admission", err)
			}
			if auth, err := store.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); err != nil || auth.StopOperationID != stop.OperationID {
				t.Fatal("initial authorization", err)
			}

			shutdown.StopOperationID = stop.OperationID
			if err := send.Encode(stop.OperationID); err != nil {
				t.Fatal(err)
			}
		case strings.HasPrefix(line, "TERMINAL "):
			if scenario != "completed" || !approved || observed || terminal.Shutdown != nil {
				t.Fatal("unexpected terminal")
			}
			raw := []byte(strings.TrimPrefix(line, "TERMINAL "))
			if json.Unmarshal(raw, &terminal) != nil || terminal.State != "stopped" || !terminal.ValidObservation() || terminal.Shutdown == nil || terminal.Shutdown.RequestSHA256 != shutdown.SHA256() || terminal.Shutdown.Outcome != "guest_shutdown_observed" {
				t.Fatal("invalid terminal")
			}
			expected := running.Status
			expected.State, expected.Shutdown, expected.StoppedAt = "stopped", terminal.Shutdown, terminal.StoppedAt
			expected.Evidence.CleanupVerified = true
			canonical, err := json.Marshal(expected)
			if err != nil || !bytes.Equal(canonical, raw) {
				t.Fatal("changed original observation")
			}
		case strings.HasPrefix(line, "CHALLENGE "):
			if stop.OperationID == "" {
				t.Fatal("challenge before admission")
			}
			stamp, payload, ok := strings.Cut(strings.TrimPrefix(line, "CHALLENGE "), " ")
			created, err := time.Parse(time.RFC3339Nano, stamp)
			if !ok || err != nil || time.Until(created) > time.Second {
				t.Fatal("invalid fixture clock or excessive skew")
			}
			raw := []byte(payload)
			var r executiongrant.StopVerificationRequest
			if approved || json.Unmarshal(raw, &r) != nil || !r.Valid() {
				t.Fatal("unexpected challenge")
			}
			expected := executiongrant.StopVerificationRequest{NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration,
				OperationID: c.OperationID, CommandSHA256: c.SHA256(), StopOperationID: stop.OperationID,
				ShutdownRequestSHA256: shutdown.SHA256(), Challenge: r.Challenge}
			canonical, err := json.Marshal(expected)
			if err != nil || !bytes.Equal(raw, canonical) {
				t.Fatal("challenge differs from pending shutdown")
			}
			// Fixture-only synchronization across the Linux VM boundary.
			// Wait before opening the transaction so all checks are fresh.
			if wait := time.Until(created); wait > 0 {
				time.Sleep(wait)
			}
			if missingAck {
				// Neither rollback nor a lost commit acknowledgement may
				// disclose an approval. Keep the child on its original
				// challenge while the control plane checks the stop again.
				fault := unconfirmedRelease(t, ctx, store, scenario == "lost_commit_ack")
				got, err := fault.approveStopVerification(ctx, cert, r)
				if !errors.Is(err, errReleaseCommit) || got != (executiongrant.StopVerificationApproval{}) {
					t.Fatal("expected no approval after an unconfirmed transaction", err)
				}
				requirePendingStopHeld(t, ctx, db, c, stop)
			}
			if scenario == "published" || scenario == "completed" || scenario == "exit_after_intent" || scenario == "exit_after_terminal" {
				// Publication needs a fresh grant issued after the challenge.
				requirePendingStopHeld(t, ctx, db, c, stop)
				auth, err := store.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256())
				if err != nil || auth.StopOperationID != stop.OperationID || auth.Grant.Payload.IssuedAt.Before(created) ||
					executiongrant.VerifyStopFor(public, auth.Grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, stop.OperationID, time.Now()) != nil {
					t.Fatal("current pending stop grant", err)
				}
				if err = send.Encode(auth.Grant); err != nil {
					t.Fatal(err)
				}
			}
			approval, err := store.approveStopVerification(ctx, cert, r)
			if err != nil || executiongrant.VerifyStopVerification(public, approval, expected, time.Now()) != nil {
				t.Fatal("pending approval", err)
			}
			if err = send.Encode(approval); err != nil {
				t.Fatal(err)
			}
			in.Close()
			approved = true
		case strings.HasPrefix(line, "REOPEN "):
			fields := strings.Fields(line)
			if !approved || exitBoundary || workspace != "" || len(fields) != 3 ||
				!(exitCode == 84 && fields[2] == "absent" || exitCode == 85 && commandHash.MatchString(fields[2])) {
				t.Fatal("invalid publication readback pins")
			}
			workspace, terminalPin = fields[1], fields[2]
		case strings.HasPrefix(line, "EXIT_AFTER_"):
			if exitCode == 0 || line != want || !approved || exitBoundary || observed || passed {
				t.Fatal("unexpected process exit boundary")
			}
			exitBoundary = true
		case line == "VERIFIED" || line == "PUBLISHED" || line == "INTERRUPTED_WORK" || line == "FAILED_ROUTE_SYNC":
			if !approved || observed || line != want {
				t.Fatal("unexpected verification")
			}
			observed = true
		case strings.HasPrefix(line, "--- PASS: TestStopVerificationJointFixture ("):
			if !observed || passed {
				t.Fatal("unexpected fixture pass")
			}
			passed = true
		default:
			if exitCode != 0 && (approved || line == "PASS") {
				t.Fatal("unexpected output from interrupted process", line)
			}
			t.Log(line)
		}
	}
	if lines.Err() != nil || limited.N == 0 {
		t.Fatal("incomplete fixture output", lines.Err())
	}
	err = cmd.Wait()
	if exitCode != 0 {
		// A timeout, test failure or Docker error cannot stand in for the
		// deliberate exit. The original process must never report success.
		var exit *exec.ExitError
		if ctx.Err() != nil || !exitBoundary || observed || passed || !errors.As(err, &exit) || exit.ExitCode() != exitCode {
			t.Fatal("missing deliberate exit at requested sync", err, ctx.Err(), exitBoundary)
		}
		if exitCode == 84 || exitCode == 85 {
			requirePendingStopHeld(t, ctx, db, c, stop)
			raw, err := json.Marshal(running.Status)
			if err != nil || workspace == "" {
				t.Fatal("missing publication readback inputs")
			}
			var input bytes.Buffer
			if err := json.NewEncoder(&input).Encode(map[string]string{
				"Scenario": "reopen", "Workspace": workspace, "Start": c.OperationID,
				"Intent": fmt.Sprintf("%x", sha256.Sum256(raw)), "Terminal": terminalPin,
			}); err != nil {
				t.Fatal(err)
			}
			reopen := exec.CommandContext(ctx, child)
			reopen.Env, reopen.Stdin, reopen.WaitDelay = cmd.Env, &input, 3*time.Second
			data, err := reopen.Output()
			if err != nil || ctx.Err() != nil ||
				!bytes.Contains(data, []byte("\nREOPENED "+c.OperationID+" "+terminalPin+"\n")) ||
				!bytes.Contains(data, []byte("--- PASS: TestStopVerificationJointFixture (")) {
				t.Fatal("fresh helper did not confirm journal after process exit", err)
			}
			t.Log("fresh helper verified journal after", scenario)
		}
	} else if err != nil || !passed {
		t.Fatal("missing expected fixture pass", err)
	}
	requirePendingStopHeld(t, ctx, db, c, stop)
	if scenario != "completed" {
		return
	}
	if terminal.Shutdown == nil {
		t.Fatal("missing terminal")
	}
	report := running
	report.Status = terminal
	report.ObservedAt = *terminal.StoppedAt
	report.ReportKey = strings.Repeat("4", 32)
	receipt, replayed, err := store.ObserveRuntime(ctx, cert, report)
	if err != nil || replayed || !receipt.Applied || !receipt.ReservationsHeld {
		t.Fatal("terminal observation", err)
	}
	input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: terminal}
	done, replayed, err := store.CompleteStop(ctx, cert, input)
	if err != nil || replayed || !done.ComputeReleased || !done.ReservationsHeld {
		t.Fatal("terminal completion", err)
	}
	if got, replayed, err := store.ObserveRuntime(ctx, cert, report); err != nil || !replayed || got != receipt {
		t.Fatal("changed observation receipt", err)
	}
	if got, replayed, err := store.CompleteStop(ctx, cert, input); err != nil || !replayed || got != done {
		t.Fatal("changed completion receipt", err)
	}
	var exact bool
	proof, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	err = db.QueryRowContext(ctx, `SELECT s.runtime_receipt::jsonb=$3::jsonb
 AND r.released_at IS NULL AND r.disk_released_at IS NULL AND r.compute_released_at=s.completed_at
 AND op.status='succeeded' AND op.revision=2
 AND (SELECT count(*) FROM operation_transitions WHERE operation_id=$1)=2
 AND (SELECT count(*) FROM outbox_events WHERE operation_id=$1 AND event_type='operation.transitioned')=2
 AND (SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$2)=2
 AND (SELECT count(*) FROM outbox_events WHERE operation_id=$2 AND event_type='machine.runtime_observed')=2
 FROM machine_stops s JOIN machine_reservations r ON r.machine_id=s.machine_id AND r.node_id=s.node_id
 JOIN operations op ON op.id=s.operation_id WHERE s.operation_id=$1`, stop.OperationID, c.OperationID, string(proof)).Scan(&exact)
	if err != nil || !exact {
		t.Fatal("unexpected persisted terminal, transitions or reservation release", err)
	}
	wantCompletion(t, ctx, db, "machine.stop", c.MachineID, stop.OperationID, c.NodeID)
}

func requirePendingStopHeld(t *testing.T, ctx context.Context, db *sql.DB, c Command, stop StopRequest) {
	t.Helper()
	var held bool
	err := db.QueryRowContext(ctx, `SELECT m.observed_state='running' AND m.desired_state='stopped'
 AND s.runtime_receipt IS NULL
 AND (SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$2)=1
 AND (SELECT count(*) FROM outbox_events WHERE operation_id=$2 AND event_type='machine.runtime_observed')=1
 AND m.current_operation_id=$2 AND s.completed_at IS NULL AND o.status='pending' AND o.revision=0
 AND r.released_at IS NULL AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL
 AND r.vcpus=$4 AND r.memory_mib=$5 AND r.disk_mib=$6
 FROM machines m JOIN machine_stops s ON s.machine_id=m.id
 JOIN operations o ON o.id=s.operation_id JOIN machine_reservations r ON r.machine_id=m.id
 WHERE m.id=$1 AND s.operation_id=$3`, c.MachineID, c.OperationID, stop.OperationID, c.ReservedVCPUs, c.ReservedMemoryMiB, c.ReservedDiskMiB).Scan(&held)
	if err != nil || !held {
		t.Fatal("verification changed pending stop or released resources", err)
	}
}
