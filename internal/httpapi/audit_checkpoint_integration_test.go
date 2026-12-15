//go:build integration

package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// SEC-07 S4 at the HTTP layer: with the audit chain head held past the lock
// timeout, the browser suspend and resume routes and the node's
// suspend-complete route answer the retryable 503 temporarily_unavailable
// and commit nothing. The browser keeps its key and the node keeps its
// journaled receipt, so each retry commits once; a further retry is a
// replay. Each admission has exactly one event, naming the owner's session,
// and the receipt one node completion linked by the suspend operation.
func TestSuspendResumeRoutesFailClosedOnHeldHead(t *testing.T) {
	f := newAuthzFixture(t)
	const unavailable = `{"error":"temporarily_unavailable"}`
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if e := f.db.QueryRowContext(f.ctx, q, args...).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	// A third running machine: f.machine has pending guest work, and the
	// fixture's checkpoint machine is already suspending.
	store := machines.NewStoreWithSigner(f.db, f.signer)
	m, _, e := store.Create(f.ctx, f.owner.id, f.projectA, "audit-suspend-machine", f.template)
	if e != nil {
		t.Fatal(e)
	}
	command, e := store.NextCommand(f.ctx, f.nodeCert)
	if e != nil || command == nil || command.MachineID != m.ID {
		t.Fatal("start command", e)
	}
	if _, e = store.AckCommand(f.ctx, f.nodeCert, command.OperationID, command.SHA256()); e != nil {
		t.Fatal(e)
	}
	report := terminalRuntimeReport(*command, "running", true)
	report.ReportKey = strings.Repeat("6", 32)
	if _, _, e = store.ObserveRuntime(f.ctx, f.nodeCert, report); e != nil {
		t.Fatal(e)
	}
	f.resources["audit-machine"] = m.ID
	ownerSession := sessionOf(t, f, f.owner.token)

	suspend := authzRoute{Method: "POST", Path: authzMachine("suspend"), Class: authzProject, Body: `{"key":"audit-busy-suspend"}`, Machine: "audit-machine"}
	q := f.request(suspend, f.real(suspend, ""), f.owner.token)
	if got := heldHead(t, f, q); got.status != 503 || strings.TrimSpace(got.body) != unavailable || count(`SELECT count(*) FROM operations WHERE action='machine.suspend' AND idempotency_key='audit-busy-suspend'`)+count(`SELECT count(*) FROM machine_checkpoints WHERE machine_id=$1`, m.ID) != 0 {
		t.Fatal("suspend without its event", got)
	}
	var admitted struct {
		Checkpoint machines.CheckpointOperation `json:"checkpoint"`
		Replayed   bool                         `json:"replayed"`
	}
	if got := f.do(t, q); got.status != 202 || json.Unmarshal([]byte(got.body), &admitted) != nil || admitted.Replayed || admitted.Checkpoint.ID == "" {
		t.Fatal("suspend retry", got)
	}
	if again := f.do(t, q); again.status != 202 || !strings.Contains(again.body, `"replayed":true`) {
		t.Fatal("suspend replay", again)
	}
	if got := routeEvents(t, f, "machine.suspend", m.ID); len(got) != 1 || got[0] != (routeEvent{f.owner.id, "session", ownerSession, m.ID, false}) {
		t.Fatal("suspend events", got)
	}

	h := strings.Repeat("e", 64)
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	cp := admitted.Checkpoint
	d := hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: cp.Discovery, RequestSHA256: cp.Discovery.SHA256(), Compatibility: compat, ProfileSHA256: cp.Discovery.Source.ProfileSHA256, GuestBootID: cp.Discovery.Source.GuestBootID, ObservedAt: cp.Discovery.IssuedAt}
	if cp, _, e = store.CompleteCheckpointDiscovery(f.ctx, f.nodeCert, d); e != nil {
		t.Fatal(e)
	}
	sc := *cp.SuspendCommand
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: cp.ID, Source: sc.ManifestSource(), Compatibility: compat, Resources: sc.Resources, CreatedAt: sc.IssuedAt, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: sc.Resources.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	result := hostruntime.SuspendResult{Version: 1, Command: sc, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: command.OperationID, CommandSHA256: command.SHA256(), HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}, ReceiptSHA256: h, ExitedAt: sc.IssuedAt}, CompletedAt: sc.IssuedAt}
	raw, _ := json.Marshal(result)
	node := authzRequest{method: "POST", path: "/v1/nodes/checkpoints/suspend-complete", body: string(raw), contentType: "application/json", clientCert: f.nodeCert}
	// The same valid receipt must confer no authority on a different
	// enrolled node, either before settlement or on the replay path.
	other := node
	other.clientCert = otherQualifiedNode(t, f)
	denyOther := func() {
		t.Helper()
		before := f.digest(t)
		if got := f.do(t, other); !authzRefusal(got) {
			t.Fatal("other node submitted suspend receipt", got.status)
		}
		authzSameDigest(t, "other node suspend receipt", before, f.digest(t))
	}
	denyOther()
	if got := heldHead(t, f, node); got.status != 503 || strings.TrimSpace(got.body) != unavailable || count(`SELECT count(*) FROM machine_checkpoints WHERE id=$1 AND state='suspending' AND suspend_receipt IS NULL`, cp.ID) != 1 {
		t.Fatal("suspend receipt settled without its event", got)
	}
	if got := f.do(t, node); got.status != 200 || !strings.Contains(got.body, `"replayed":false`) {
		t.Fatal("suspend receipt retry", got)
	}
	if got := f.do(t, node); got.status != 200 || !strings.Contains(got.body, `"replayed":true`) {
		t.Fatal("suspend receipt replay", got)
	}
	denyOther()
	fingerprint := sha256.Sum256(f.nodeCert.Raw)
	digest := sha256.Sum256(raw)
	suspendOp := cp.Discovery.Source.SuspendOperationID
	if n := count(`SELECT count(*) FROM audit_events WHERE action='machine.suspend' AND target_id=$1 AND operation_id=$2 AND actor_kind='node' AND actor_id='node-a' AND authn_method='node_mtls' AND outcome='succeeded' AND node_cert_fingerprint=$3 AND details->>'receipt_sha256'=$4`, m.ID, suspendOp, fingerprint[:], hex.EncodeToString(digest[:])); n != 1 || len(routeEvents(t, f, "machine.suspend", m.ID)) != 2 {
		t.Fatal("suspend completion", n)
	}

	resume := authzRoute{Method: "POST", Path: authzMachine("resume"), Class: authzProject, Body: `{"key":"audit-busy-resume"}`, Machine: "audit-machine"}
	q = f.request(resume, f.real(resume, ""), f.owner.token)
	if got := heldHead(t, f, q); got.status != 503 || strings.TrimSpace(got.body) != unavailable || count(`SELECT count(*) FROM operations WHERE action='machine.resume' AND idempotency_key='audit-busy-resume'`) != 0 {
		t.Fatal("resume without its event", got)
	}
	if got := f.do(t, q); got.status != 202 || !strings.Contains(got.body, `"replayed":false`) {
		t.Fatal("resume retry", got)
	}
	if again := f.do(t, q); again.status != 202 || !strings.Contains(again.body, `"replayed":true`) {
		t.Fatal("resume replay", again)
	}
	if got := routeEvents(t, f, "machine.resume", m.ID); len(got) != 1 || got[0] != (routeEvent{f.owner.id, "session", ownerSession, m.ID, false}) {
		t.Fatal("resume events", got)
	}
	receipt, e := audit.VerifyDatabase(f.ctx, f.db, 1, true)
	if e != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatal(receipt, e)
	}
}
