//go:build integration

package hostruntime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The SQL test owns admission and signing. This process keeps the real
// workspace alive from qualification through the locked node comparison.
// Local message types avoid a hostruntime -> teardownproof import cycle.
func TestTeardownJointOrdinaryFixture(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" {
		t.Skip("requires isolated teardown fixture")
	}
	var root, scratch unix.Statfs_t
	var st unix.Stat_t
	if os.Geteuid() != 0 || rebootFixtureParent() != "/root" || unix.Statfs("/", &root) != nil || root.Flags&unix.ST_RDONLY == 0 ||
		unix.Statfs("/root", &scratch) != nil || scratch.Type != unix.TMPFS_MAGIC || unix.Lstat("/root", &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 {
		t.Fatal("requires read-only Linux container with private /root tmpfs")
	}
	send := func(value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		deletedPairCheck(t, err)
		_, err = fmt.Printf("JOINT %s\n", raw)
		deletedPairCheck(t, err)
	}
	scanner := bufio.NewScanner(os.Stdin)
	receive := func(v any) {
		t.Helper()
		if !scanner.Scan() {
			t.Fatal("missing admission", scanner.Err())
		}
		deletedPairCheck(t, decode(scanner.Bytes(), v))
	}
	q, add := inventoryFixtureForCommand(t)
	q.NodeID = "node-a"
	public, receipt := teardownComparatorQualification(t, &q)
	lane, err := laneWorkspace(q.FleetProfile)
	deletedPairCheck(t, err)
	var qualification Receipt
	readInventoryRecord(t, filepath.Join(lane.Workspace, "operations", testID+".receipt.json"), &qualification)
	if !qualification.ValidQualificationEvidence() || snapshotHash(qualification) != receipt {
		t.Fatal("qualification identity")
	}
	send(struct {
		Receipt        Receipt
		Public, NodeID string
	}{qualification, public, q.NodeID})
	var start struct {
		Owner         RecoveryOwnerClaim
		CommandSHA256 string
		Restart       bool
	}
	receive(&start)
	id := start.Owner.OwnerOperationID
	if !operationPattern.MatchString(id) || !digestPattern.MatchString(start.CommandSHA256) || !operationPattern.MatchString(start.Owner.MachineID) || start.Owner.ProjectID == "" {
		t.Fatal("invalid admission")
	}
	q.Owners = []RecoveryOwnerClaim{start.Owner}
	add(id, id, 65536, start.CommandSHA256, time.Now().UTC().Add(-2*time.Second))
	if start.Restart {
		// Match the clean filesystem sizes reported by teardownShutdown.
		resizeTeardownDisks(t, q, id, id)
	}
	m := teardownMachine(t, q, id)
	run := func(head, digest string) {
		t.Helper()
		if !m.active.ValidObservation() || m.active.State != "running" || m.active.OperationID != head || m.active.CommandSHA256 != digest {
			t.Fatal("invalid fixture start")
		}
		send(m.active)
		var stop struct{ OperationID string }
		receive(&stop)
		stopped, err := m.StopAuthorized(t.Context(), head, digest, stop.OperationID)
		deletedPairCheck(t, err)
		if !stopped.ValidObservation() || stopped.State != "stopped" {
			t.Fatal("invalid fixture stop", stopped.StartedAt, stopped.StoppedAt)
		}
		send(stopped)
	}
	head, digest := id, start.CommandSHA256
	run(head, digest)
	if start.Restart {
		var spec RestartSpec
		receive(&spec)
		if !spec.valid() || spec.ColdOrigin != nil || spec.Generation != 2 || spec.DiskOwnerOperationID != id ||
			spec.PreviousOperationID != id || spec.PreviousCommandSHA256 != digest || spec.CommandSHA256 == digest {
			t.Fatal("unexpected restart lineage")
		}
		head, digest = spec.OperationID, spec.CommandSHA256
		prepared := add(id, head, m.p.UID, digest, time.Now().UTC().Add(-2*time.Second))
		launchTeardownRestart(t, m, prepared, spec, "fedcba98-7654-3210-fedc-ba9876543210")
		run(head, digest)
	}
	var remove struct{ OperationID string }
	receive(&remove)
	deleted, err := m.Delete(t.Context(), head, digest, remove.OperationID)
	deletedPairCheck(t, err)
	if !deleted.Valid() || deleted.OriginalOperationID != head || deleted.CommandSHA256 != digest {
		t.Fatal("deletion does not match final command")
	}
	send(deleted)

	// Pass only the fixture's independent observations to the node. Its stdin
	// remains connected directly to SQL for the signed export and challenges.
	before := deletedOwnerTree(t, q.FleetProfile.Workspace)
	raw, err := json.Marshal(struct {
		Request                    RecoveryInventoryRequest
		Public, Challenge, Receipt string
	}{q, public, testID, receipt})
	deletedPairCheck(t, err)
	binary, err := os.Executable()
	deletedPairCheck(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	child := exec.CommandContext(ctx, filepath.Join(filepath.Dir(binary), "nodeteardown.test"), "-test.v", "-test.run=^TestTeardownJointOrdinaryComparator$")
	child.Env = append(os.Environ(), "SHAPEBOX_TEST_JOINT_LOCAL="+string(raw))
	child.Stdin = os.Stdin
	var out bytes.Buffer
	child.Stdout = io.MultiWriter(os.Stdout, &out)
	child.Stderr = os.Stderr
	deletedPairCheck(t, child.Run())
	if !bytes.Contains(out.Bytes(), []byte("--- PASS: TestTeardownJointOrdinaryComparator (")) || before != deletedOwnerTree(t, q.FleetProfile.Workspace) {
		t.Fatal("missing node review or changed workspace")
	}
}
