//go:build integration

package httpapi

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// The node observations and disk hashes are synthetic. Drive the real
// admission, replay, reservations and browser authorization through HTTP.
func TestSnapshotForkAdmissionHTTP(t *testing.T) {
	checkSnapshotForkAdmissionHTTP(t, linuxForkSource)
}

func TestAndroidSnapshotForkAdmissionHTTP(t *testing.T) {
	checkSnapshotForkAdmissionHTTP(t, androidForkSource)
}

func checkSnapshotForkAdmissionHTTP(t *testing.T, kind coldSourceKind) {
	t.Helper()
	f, s, cert, owner, source, start, stopped, _ := coldRestartSource(t, kind)
	want := machines.LinuxForkDisclosure()
	if kind == androidForkSource {
		want = androidruntime.AndroidForkDisclosure()
	}
	requalify(t, f.ctx, f.db, start.NodeID, qualificationtest.Requalification{
		Receipt: `jsonb_set(q.receipt,'{host_generation,profile_sha256}',to_jsonb(repeat('7',64)))`,
	})
	stop, _, err := s.Stop(f.ctx, owner.User.ID, f.project, source, "stop-source")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeStop(f.ctx, cert, start.OperationID, start.SHA256()); err != nil {
		t.Fatal(err)
	}
	stopped.ReportKey = authzHex(t)
	stopped.ObservedAt = time.Now().UTC()
	stopped.Status.State = "stopped"
	stopped.Status.StoppedAt = &stopped.ObservedAt
	stopped.Status.Evidence.CleanupVerified = true
	q := guestprotocol.ShutdownRequest{
		Version: 1, StopOperationID: stop.OperationID, StartOperationID: start.OperationID,
		StartCommandSHA256: start.SHA256(), GuestBootID: stopped.Status.GuestBootID, AgentEpoch: authzHex(t),
	}
	root := hostruntime.FilesystemCleanEvidence{
		Version: 1, Scope: "ext4_superblock_clean_v1", UUID: authzHex(t), FilesystemBytes: 128 << 20,
		BlockSize: 4096, SuperblockSHA256: strings.Repeat("a", 64), CleanlyUnmounted: true,
		ChecksumVerified: true, OrphansAbsent: true, ErrorsAbsent: true,
	}
	data := root
	data.UUID = authzHex(t)
	if kind == androidForkSource {
		root.FilesystemBytes, data.FilesystemBytes = 4<<30, 8<<30
	}
	exit := 0
	stopped.Status.Shutdown = &hostruntime.ShutdownEvidence{
		Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID,
		StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch,
		RequestSHA256: q.SHA256(), GuestAccepted: true, GuestDrained: true, GuestSynced: true,
		ProcessExited: true, ExitCode: &exit, Outcome: "guest_shutdown_observed", RootFilesystem: &root, DataFilesystem: &data,
	}
	if _, _, err := s.ObserveRuntime(f.ctx, cert, stopped); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompleteStop(f.ctx, cert, machines.StopResult{
		StopOperationID: stop.OperationID, CommandSHA256: start.SHA256(), Status: stopped.Status,
	}); err != nil {
		t.Fatal(err)
	}
	snap, _, err := s.CreateSnapshot(f.ctx, owner.User.ID, f.project, source, "paired")
	if err != nil {
		t.Fatal(err)
	}
	manifest := hostruntime.SnapshotManifest{
		Version: 1, Command: snap.Command, Consistency: "offline", Durability: "local_ready",
		Root:      hostruntime.SnapshotDisk{Bytes: root.FilesystemBytes, SHA256: strings.Repeat("a", 64)},
		Data:      hostruntime.SnapshotDisk{Bytes: data.FilesystemBytes, SHA256: strings.Repeat("b", 64)},
		CreatedAt: snap.Command.IssuedAt.Add(time.Millisecond),
	}
	if _, _, err := s.CompleteSnapshot(f.ctx, cert, hostruntime.SnapshotResult{
		Version: 1, OperationID: snap.CreateOperationID, CommandSHA256: snap.Command.SHA256(),
		SnapshotID: snap.ID, State: "ready", Manifest: &manifest, ManifestSHA256: manifest.SHA256(),
	}); err != nil {
		t.Fatal(err)
	}

	other, err := f.service.Provision(f.ctx, f.token, authzHex(t), "project.create", auth.ProvisionSpec{Name: "Other", OwnerID: owner.User.ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	viewer, _ := gatewayMember(t, f, f.project, "viewer")
	restore := func(project, token string, status int, out any) {
		t.Helper()
		path := "/v1/projects/" + project + "/snapshots/" + snap.ID + "/restore"
		terminalPOST(t, f, path, token, `{"key":"fork"}`, status, out)
	}
	type answer struct {
		Machine    machines.Machine              `json:"machine"`
		Replayed   *bool                         `json:"replayed"`
		Disclosure androidruntime.ForkDisclosure `json:"fork_disclosure"`
	}
	var first, again answer
	restore(f.project, f.token, http.StatusAccepted, &first)
	m := first.Machine
	if first.Replayed == nil || *first.Replayed || m.ID == source || m.ProjectID != f.project ||
		m.OperationID == start.OperationID || m.AssignmentID == start.AssignmentID || m.Generation != 1 ||
		m.TemplateID != snap.TemplateID || !reflect.DeepEqual(first.Disclosure, want) ||
		slices.Contains(first.Disclosure.Copied, "android_device_identifiers") != (kind == androidForkSource) ||
		!slices.Contains(first.Disclosure.Copied, "app_credentials_and_tokens") ||
		!slices.Contains(first.Disclosure.Reset, "ssh_host_keys") {
		t.Fatal("unexpected fork identity or disclosure")
	}
	// A known key must not bypass membership or snapshot scope on replay.
	for _, denied := range []struct{ project, token string }{{f.project, viewer}, {other.ProjectID, f.token}} {
		var refusal map[string]string
		restore(denied.project, denied.token, http.StatusForbidden, &refusal)
		if len(refusal) != 1 || refusal["error"] != "unauthorized" {
			t.Fatal("restore refusal disclosed details")
		}
	}
	restore(f.project, f.token, http.StatusAccepted, &again)
	if again.Replayed == nil || !*again.Replayed || !reflect.DeepEqual(again.Machine, m) || !reflect.DeepEqual(again.Disclosure, first.Disclosure) {
		t.Fatal("restore replay changed identity or disclosure")
	}

	const query = `SELECT e.payload FROM operations o
 JOIN machines m ON m.operation_id=o.id AND m.project_id=o.project_id
 JOIN machine_reservations r ON r.machine_id=m.id AND r.project_id=m.project_id AND r.released_at IS NULL
 JOIN snapshot_restore_references x ON x.operation_id=o.id AND x.machine_id=m.id AND x.released_at IS NULL
 JOIN outbox_events e ON e.operation_id=o.id AND e.event_type='operation.requested'
 JOIN audit_events a ON a.operation_id=o.id AND a.action='snapshot.restore' AND a.project_id=m.project_id
 WHERE o.action='machine.restore' AND o.project_id=$1 AND o.id=$2 AND m.id=$3 AND m.assignment_id=$4
 AND x.snapshot_id=$5 AND a.target_id=$5 AND a.actor_id=$6 AND a.auth_session_id=$7
 AND (SELECT count(*) FROM operations WHERE action='machine.restore')=1
 AND (SELECT count(*) FROM snapshot_restore_references)=1
 AND (SELECT count(*) FROM audit_events WHERE action='snapshot.restore')=1
 AND (SELECT count(*) FROM machines)=2`
	var raw []byte
	if err := f.db.QueryRowContext(f.ctx, query, f.project, m.OperationID, m.ID, m.AssignmentID, snap.ID, owner.User.ID, owner.SessionID).Scan(&raw); err != nil {
		t.Fatal("missing or duplicate durable fork admission", err)
	}
	var cmd machines.Command
	if json.Unmarshal(raw, &cmd) != nil || !cmd.Valid() || cmd.RestoreIdentity == nil ||
		cmd.RestoreIdentity.MachineID != m.ID || cmd.RestoreIdentity.OperationID != m.OperationID ||
		cmd.RestoreIdentity.SnapshotID != snap.ID || cmd.SnapshotManifestSHA256 != manifest.SHA256() ||
		cmd.RestoreProjectID != f.project || cmd.AssignmentID != m.AssignmentID {
		t.Fatal("queued restore does not bind the admitted fork to the disk pair")
	}
	if kind == androidForkSource {
		shape := hostruntime.AndroidRuntimeShape()
		var artifacts hostruntime.RuntimeArtifacts
		if cmd.Template.RuntimeProfile == nil || *cmd.Template.RuntimeProfile != shape ||
			cmd.Template.RuntimeProfileSHA256 != shape.SHA256() || json.Unmarshal(cmd.Artifacts, &artifacts) != nil ||
			artifacts.Kernel != hostruntime.AndroidKernelSHA256 || artifacts.Initrd != strings.Repeat("9", 64) {
			t.Fatal("Android fork lost the runtime profile, kernel or early-boot identity gate")
		}
		for _, copied := range []string{"android_keystore_keys", "adb_keys", "installed_apps_and_app_data"} {
			if !slices.Contains(first.Disclosure.Copied, copied) || slices.Contains(first.Disclosure.Reset, copied) {
				t.Fatal("incorrect Android disclosure for", copied)
			}
		}
	}
}
