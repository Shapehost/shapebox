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
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The SQL test owns admission and signing. This process keeps the real
// workspace alive from qualification through the locked node comparison.
// Local message types avoid a hostruntime -> teardownproof import cycle.
func TestTeardownJointOrdinaryFixture(t *testing.T) {
	jointInventoryFixture(t, "TestTeardownJointOrdinaryComparator", jointHistory{})
}

func TestTeardownJointPairedFixture(t *testing.T) {
	jointInventoryFixture(t, "TestTeardownJointPairedComparator", jointHistory{paired: true})
}

func TestTeardownJointWarmFixture(t *testing.T) {
	jointInventoryFixture(t, "TestTeardownJointWarmComparator", jointHistory{paired: true, warm: true})
}

func TestTeardownJointFourOwnerFixture(t *testing.T) {
	jointInventoryFixture(t, "TestTeardownJointMixedComparator", jointHistory{paired: true}, jointHistory{paired: true, warm: true})
}

func TestTeardownJointMixedAssignmentFixture(t *testing.T) {
	jointInventoryFixture(t, "TestTeardownJointMixedAssignmentComparator", jointHistory{paired: true}, jointHistory{})
}

type jointHistory struct{ paired, warm bool }

func jointInventoryFixture(t *testing.T, childName string, histories ...jointHistory) {
	t.Helper()
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" {
		t.Skip("requires isolated teardown fixture")
	}
	var root, scratch unix.Statfs_t
	var st unix.Stat_t
	if os.Geteuid() != 0 || rebootFixtureParent() != "/root" || unix.Statfs("/", &root) != nil || root.Flags&unix.ST_RDONLY == 0 ||
		unix.Statfs("/root", &scratch) != nil || scratch.Type != unix.TMPFS_MAGIC || unix.Lstat("/root", &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 {
		t.Fatal("requires read-only Linux container with private /root tmpfs")
	}
	// A standalone owner requires the assignment review even when the
	// same workspace also contains both members of a snapshot fork.
	assignment := slices.ContainsFunc(histories, func(h jointHistory) bool { return !h.paired })
	// Exercise the installed DATA path boundary while keeping the
	// independent review records on the private /root mount.
	var data, parent unix.Stat_t
	var fs unix.Statfs_t
	if os.TempDir() != "/root" || unix.Lstat("/var", &parent) != nil || parent.Mode&unix.S_IFMT != unix.S_IFDIR ||
		unix.Lstat("/var/lib", &data) != nil || data.Mode != unix.S_IFDIR|0700 || data.Uid != 0 || data.Gid != 0 ||
		data.Dev == parent.Dev || data.Dev == st.Dev || unix.Statfs("/var/lib", &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		t.Fatal("requires separate private /var/lib and /root tmpfs mounts")
	}
	t.Setenv("SHAPEBOX_CHECKPOINT_TEST_PARENT", "/var/lib")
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
	enrolled := len(histories) == 1 && histories[0].paired && !histories[0].warm
	if enrolled {
		receive(&q.NodeID)
		if !operationPattern.MatchString(q.NodeID) {
			t.Fatal("invalid reserved node")
		}
	}
	// Keep the handoff outside the workspace and alive across reviewer exits.
	var dir string
	if !assignment {
		dir = t.TempDir()
		deletedPairCheck(t, os.Chmod(dir, 0700))
	}
	// Pass only the fixture's independent observations to the node. Its stdin
	// remains connected directly to SQL for the signed export and challenges.
	var probeOnly bool
	run := func(childName, phase, public, challenge, receipt string) {
		t.Helper()
		before := deletedOwnerTree(t, q.FleetProfile.Workspace)
		raw, err := json.Marshal(struct {
			Request                    RecoveryInventoryRequest
			Public, Challenge, Receipt string
			ProbeOnly                  bool
		}{q, public, challenge, receipt, probeOnly})
		deletedPairCheck(t, err)
		binary, err := os.Executable()
		deletedPairCheck(t, err)
		limit := time.Minute
		// Allow the 90-second cold comparator to finish and report its result
		// before the two-minute SQL fixture expires.
		if enrolled && phase == "second" {
			limit = 105 * time.Second
		}
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()
		child := exec.CommandContext(ctx, filepath.Join(filepath.Dir(binary), "nodeteardown.test"), "-test.v", "-test.run=^"+childName+"$")
		child.Env = append(os.Environ(), "SHAPEBOX_TEST_JOINT_LOCAL="+string(raw))
		if phase != "" {
			child.Env = append(child.Env, "SHAPEBOX_TEST_JOINT_PHASE="+phase, "SHAPEBOX_TEST_JOINT_DIR="+dir)
		}
		if enrolled && (phase == "command" || phase == "first" || phase == "second") {
			child.Env = append(child.Env, "SHAPEBOX_TEST_JOINT_ENROLLED=1")
		}
		child.Stdin = os.Stdin
		var out bytes.Buffer
		child.Stdout = io.MultiWriter(os.Stdout, &out)
		child.Stderr = os.Stderr
		deletedPairCheck(t, child.Run())
		if !bytes.Contains(out.Bytes(), []byte("--- PASS: "+childName+" (")) || before != deletedOwnerTree(t, q.FleetProfile.Workspace) {
			t.Fatal("missing node review or changed workspace")
		}
	}
	challenge := testID
	sendQualification := func(public, receipt string) {
		t.Helper()
		lane, err := laneWorkspace(q.FleetProfile)
		deletedPairCheck(t, err)
		var qualification Receipt
		readInventoryRecord(t, filepath.Join(lane.Workspace, "operations", challenge+".receipt.json"), &qualification)
		if qualification.OperationID != challenge || !qualification.ValidQualificationEvidence() || snapshotHash(qualification) != receipt {
			t.Fatal("qualification identity")
		}
		send(struct {
			Receipt        Receipt
			Public, NodeID string
		}{qualification, public, q.NodeID})
	}
	var exchange *teardownQualificationExchange
	if enrolled {
		exchange = &teardownQualificationExchange{
			issue: func(public string, r *Receipt) {
				run("TestJointInstallBootstrap", "bootstrap", public, "", "")
				send(q.OldGeneration)
				// Let the enrolled client persist its challenge before the simulated
				// helper records the operation. Only one child reads the pipe at a time.
				run("TestJointCommand", "command", public, "", "")
				var issued struct {
					ID       string
					IssuedAt time.Time
				}
				receive(&issued)
				if !operationPattern.MatchString(issued.ID) || issued.IssuedAt.IsZero() {
					t.Fatal("invalid qualification challenge")
				}
				challenge = issued.ID
				r.OperationID = challenge
				r.StartedAt = issued.IssuedAt.UTC().Add(time.Millisecond)
				r.CompletedAt = r.StartedAt.Add(time.Millisecond)
			},
			accept: func(public string, a *QualificationProvenanceAcceptance) {
				sendQualification(public, a.ReceiptSHA256)
				// Mirror enrollment.QualificationResult without an import cycle.
				var result struct {
					ChallengeID      string    `json:"challenge_id"`
					Epoch            int64     `json:"epoch"`
					GenerationSHA256 string    `json:"generation_sha256"`
					ReceiptSHA256    string    `json:"receipt_sha256"`
					AcceptedAt       time.Time `json:"accepted_at"`
					ValidUntil       time.Time `json:"valid_until"`
					Scope            string    `json:"scope"`
					Ready            bool      `json:"ready"`
				}
				receive(&result)
				if result.ChallengeID != a.ChallengeID || result.GenerationSHA256 != a.GenerationSHA256 ||
					result.ReceiptSHA256 != a.ReceiptSHA256 || result.Epoch < 1 || result.Scope != "linux_smoke_only" || result.Ready {
					t.Fatal("qualification acceptance mismatch")
				}
				a.Epoch, a.AcceptedAt, a.ValidUntil = result.Epoch, result.AcceptedAt.UTC(), result.ValidUntil.UTC()
			},
		}
	}
	// Admission accounts for the retained checkpoint alongside both
	// machines and their offline snapshot during local restore.
	envelope := envelopeFixture()
	envelope.Fleet.DiskMiB = 4096
	public, receipt := teardownQualificationWithExchange(t, &q, envelope, exchange)
	if enrolled {
		// The child requests its own command before SQL sends any bytes.
		// Leave the host scanner idle until the child has reopened its inbox.
		run("TestJointCommand", "command", public, challenge, receipt)
	} else {
		sendQualification(public, receipt)
	}
	// Each source receives a fresh local owner list, while all journals and
	// snapshot artifacts remain under the same qualified workspace.
	for _, history := range histories {
		uid := q.FleetLimits.UIDBase + uint32(len(q.Owners))
		owners, probes := jointHistoryFixture(t, q, history, uid, add, send, receive)
		if probes && !enrolled {
			t.Fatal("issuer probes require a single cold pair")
		}
		probeOnly = probes
		q.Owners = append(q.Owners, owners...)
	}
	slices.SortFunc(q.Owners, func(a, b RecoveryOwnerClaim) int { return strings.Compare(a.OwnerOperationID, b.OwnerOperationID) })
	if assignment {
		run(childName, "", public, challenge, receipt)
		return
	}
	run(childName, "first", public, challenge, receipt)
	run(childName, "second", public, challenge, receipt)
}

func jointHistoryFixture(t *testing.T, q RecoveryInventoryRequest, history jointHistory, uid uint32, add func(string, string, uint32, string, time.Time) PersistentOwnership, send, receive func(any)) ([]RecoveryOwnerClaim, bool) {
	t.Helper()
	paired, warm := history.paired, history.warm
	var start struct {
		Owner         RecoveryOwnerClaim
		CommandSHA256 string
		Restart       bool
		Fork          bool
		Warm          bool
		ProbeOnly     bool
	}
	receive(&start)
	// Only the single ordinary fixture exercises a restart. The mixed
	// assignment must contain a standalone create, stop and deletion.
	if start.Warm != warm || start.Fork != paired || start.Restart && (paired || len(q.Owners) != 0) {
		t.Fatal("unexpected inventory case")
	}
	id := start.Owner.OwnerOperationID
	if !operationPattern.MatchString(id) || !digestPattern.MatchString(start.CommandSHA256) || !operationPattern.MatchString(start.Owner.MachineID) || start.Owner.ProjectID == "" {
		t.Fatal("invalid admission")
	}
	q.Owners = []RecoveryOwnerClaim{start.Owner}
	add(id, id, uid, start.CommandSHA256, time.Now().UTC().Add(-2*time.Second))
	// Every source, including the standalone assignment, must match
	// the clean filesystem sizes reported by teardownShutdown.
	prepared := resizeInventoryDisks(t, q, id, id, teardownDiskBytes)
	m := teardownMachine(t, q, id)
	run := func(m *PersistentManager, head, digest string) {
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
	var pin CheckpointPin
	if warm {
		pin = jointWarmSource(t, q, m, prepared, add, send, receive)
		head, digest = m.active.OperationID, m.active.CommandSHA256
	} else {
		run(m, head, digest)
	}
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
		run(m, head, digest)
	}
	removeOwner := func(m *PersistentManager, head, digest string) {
		t.Helper()
		var remove struct{ OperationID string }
		receive(&remove)
		deleted, err := m.Delete(t.Context(), head, digest, remove.OperationID)
		deletedPairCheck(t, err)
		if !deleted.Valid() || deleted.OriginalOperationID != head || deleted.CommandSHA256 != digest {
			t.Fatal("deletion does not match final command")
		}
		send(deleted)
	}
	var capture SnapshotCommand
	if paired {
		receive(&capture)
		generation := int64(1)
		if warm {
			generation = 2
		}
		record := jointStoppedCapture(t, q, m, capture, head, generation)
		ready, err := (&PersistentFleet{p: q.FleetProfile}).Snapshot(t.Context(), capture)
		deletedPairCheck(t, err)
		deletedPairCheck(t, ready.ValidateFor(capture))
		if ready.ManifestSHA256 != record.Manifest.SHA256() {
			t.Fatal("wrong published manifest")
		}
		send(ready)
		var spec SnapshotRestoreSpec
		receive(&spec)
		restore := snapshotRestoreRecord{Spec: spec, Manifest: record.Manifest}
		if !restore.valid() || spec.NetworkMode != m.p.PersistentNetworkMode || spec.OperationID == id || spec.Identity.MachineID == start.Owner.MachineID {
			t.Fatal("invalid local snapshot restore")
		}
		forkID := spec.OperationID
		q.Owners = append(q.Owners, RecoveryOwnerClaim{OwnerOperationID: forkID, ProjectID: spec.ProjectID, MachineID: spec.Identity.MachineID})
		prep := add(forkID, forkID, uid+1, spec.CommandSHA256, time.Now().UTC().Add(-2*time.Second))
		fork := launchTeardownFork(t, q, prep, spec, record)
		run(fork, forkID, spec.CommandSHA256)
		removeOwner(fork, forkID, spec.CommandSHA256)
	}
	if warm {
		jointWarmDelete(t, q, start.Owner, m.active, pin, send, receive)
	} else {
		removeOwner(m, head, digest)
	}
	if paired {
		var command SnapshotCommand
		receive(&command)
		if !command.Valid() || command.Action != "delete" || !sameSnapshotSource(capture, command) {
			t.Fatal("unexpected snapshot deletion")
		}
		result, err := (&PersistentFleet{p: q.FleetProfile}).Snapshot(t.Context(), command)
		deletedPairCheck(t, err)
		deletedPairCheck(t, result.ValidateFor(command))
		send(result)
	}

	return q.Owners, start.ProbeOnly
}

// Validate the SQL command against the local stop journal before publishing
// the fixture pair. The disk files and filesystem clean evidence are synthetic.
func jointStoppedCapture(t *testing.T, q RecoveryInventoryRequest, m *PersistentManager, c SnapshotCommand, head string, generation int64) snapshotRecord {
	t.Helper()
	owner := q.Owners[0]
	p := q.FleetProfile
	if !c.Valid() || c.Action != "create" || c.SourceGeneration != generation || c.SourceMachineID != owner.MachineID || c.ProjectID != owner.ProjectID ||
		c.DiskOwnerOperationID != owner.OwnerOperationID || c.SourceStartOperationID != head ||
		c.SourceNodeID != q.NodeID || c.SourceNodeGenerationSHA256 != q.OldGeneration.SHA256() || c.QualifiedProfileSHA256 != q.OldGeneration.ProfileSHA256 ||
		!sameRuntimeProfile(c.RuntimeProfile, p.RuntimeProfile) || c.RuntimeProfileSHA256 != p.RuntimeProfileSHA256 ||
		c.InitrdSHA256 != profileInitrdHash(p) || c.KernelSHA256 != p.Kernel.SHA256 || c.RootFSSHA256 != p.RootFS.SHA256 || c.DataDiskSHA256 != p.DataDisk.SHA256 {
		t.Fatal("capture does not match local qualification or owner")
	}
	waitJointIssued(t, c.IssuedAt)
	lock, err := m.snapshotLock()
	deletedPairCheck(t, err)
	defer lock.Close()
	status, err := m.snapshotStopped(t.Context(), lock, c)
	deletedPairCheck(t, err)
	record := captureTeardownPair(t, p.Workspace, m.p, c)
	if record.Root.Bytes != status.Shutdown.RootFilesystem.FilesystemBytes || record.Data.Bytes != status.Shutdown.DataFilesystem.FilesystemBytes {
		t.Fatal("capture size differs from shutdown")
	}
	return record
}

func waitJointIssued(t *testing.T, issued time.Time) {
	t.Helper()
	if delay := time.Until(issued); delay > 0 {
		if delay > 5*time.Second {
			t.Fatal("SQL clock too far ahead", delay)
		}
		select {
		case <-time.After(delay):
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
	}
}
