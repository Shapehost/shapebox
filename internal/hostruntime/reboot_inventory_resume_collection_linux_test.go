//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// versionTwoCollectionOperation is the collection operation of these fixtures;
// it differs from every operation the retired-resume fixture already uses.
var versionTwoCollectionOperation = strings.Repeat("9", 32)

// readInventoryRecord decodes one record the production executors wrote.
func readInventoryRecord(t *testing.T, name string, out any) {
	t.Helper()
	raw, e := os.ReadFile(name)
	if e != nil || decode(raw, out) != nil {
		t.Fatal("decode", name, e)
	}
}

// collectAfterRetry collects the retired checkpoint consumed by the launched
// version 2 retry, with refs as the collection's resume disposal references.
func (f retiredResumeInventory) collectAfterRetry(t *testing.T, retry ResumeCommand, refs []checkpoint.ResumeRetirementDisposalReference) CheckpointCollectResult {
	t.Helper()
	var target SuspendResult
	readInventoryRecord(t, filepath.Join(f.base(), "persistent-checkpoints", retry.Manifest.Source.SuspendOperationID+".suspended.json"), &target)
	var resumed ResumeResult
	readInventoryRecord(t, filepath.Join(f.base(), "persistent-checkpoints", retry.Identity.OperationID+".resumed.json"), &resumed)
	return inventoryCollectConsumed(t, f.q, target, resumed, f.payload, versionTwoCollectionOperation, refs)
}

func requireInventoryRefusal(t *testing.T, e error, reason string) {
	t.Helper()
	var refusal *RecoveryInventoryRefusal
	if !errors.As(e, &refusal) || !errors.Is(e, ErrRecoveryRequired) || refusal.Reason != reason {
		t.Fatalf("want refusal %q, got %v", reason, e)
	}
}

// TestRebootInventoryAcceptsVersionTwoCollectionBoundToDisposal is the end to
// end acceptance: the real retirement and disposal executors retire and
// dispose the never-launched attempt, the exact version 2 retry consumes the
// checkpoint, and the real store collects it after that disposal. The
// inventory accepts the collection only through the typed disposal receipt.
func TestRebootInventoryAcceptsVersionTwoCollectionBoundToDisposal(t *testing.T) {
	f := newRetiredResumeInventory(t, false, true)
	retry := f.launchRetry(t)
	ref := f.disposed.StoreDisposal()
	result := f.collectAfterRetry(t, retry, []checkpoint.ResumeRetirementDisposalReference{ref})
	if result.Command.Version != 2 || result.Collection.Version != 2 || result.Collection.Ownership.Phase != "retired" || result.Collection.Ownership.Version != 2 {
		t.Fatal("fixture is not a version 2 collection")
	}
	inventoryHistoricalCollectionGroup(t, &f.q, 61002)
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal("bound version 2 collection refused", e)
	}
	if !g.Valid() {
		t.Fatal("invalid graph")
	}
	again, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil || again.SHA256() != g.SHA256() {
		t.Fatal("replay changed", e)
	}
	base := "fleet/" + f.q.Owners[0].OwnerOperationID + "/"
	id := retry.Manifest.CheckpointID
	completed := base + "checkpoint-collections/" + id + ".completed.json"
	disposed := base + "persistent-checkpoints/" + f.id() + ".resume-disposed.json"
	if !inventoryHasEdge(g, "command_parent", completed, disposed) {
		t.Fatal("collection not linked to its typed disposal receipt")
	}
	if !inventoryHasEdge(g, "manifest_parent", base+"persistent-checkpoints/"+f.id()+".resume-intent.json", base+"checkpoint-artifacts/"+id+".collected.json") {
		t.Fatal("retired attempt not linked to the collected checkpoint")
	}
	if !inventoryHasEdge(g, "command_parent", base+"checkpoint-artifacts/"+id+".ownership.json", base+"persistent-checkpoints/"+f.id()+".resume-retired.json") {
		t.Fatal("retired ownership not bound to its retirement receipt")
	}
	for _, n := range g.Nodes {
		if n.Path == disposed && (n.Kind != "result" || n.ContentSHA256 != rebootTestRecordSHA256(t, *f.disposed)) {
			t.Fatal("disposal receipt node is not the executor's exact record")
		}
	}
}

// rebootTestRecordSHA256 is the raw digest of a record written as compact
// json.Marshal bytes, which is what the control plane recomputes from its own
// typed rows (rebootRecordSHA256).
func rebootTestRecordSHA256(t *testing.T, v any) string {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// TestRebootInventoryRefusesVersionTwoCollectionWithSubstitutedDisposal keeps
// every record self-consistent (hostruntime intent and receipt, store intent
// and receipt) but names a receipt digest no typed disposal produced.
func TestRebootInventoryRefusesVersionTwoCollectionWithSubstitutedDisposal(t *testing.T) {
	f := newRetiredResumeInventory(t, false, true)
	retry := f.launchRetry(t)
	ref := f.disposed.StoreDisposal()
	f.collectAfterRetry(t, retry, []checkpoint.ResumeRetirementDisposalReference{ref})
	inventoryHistoricalCollectionGroup(t, &f.q, 61002)
	id := retry.Manifest.CheckpointID
	substitute := strings.Repeat("0", 64)
	for _, name := range []string{"checkpoint-collections/" + id + ".intent.json", "checkpoint-collections/" + id + ".completed.json", "checkpoint-artifacts/" + id + ".collection-intent.json", "checkpoint-artifacts/" + id + ".collected.json"} {
		file := filepath.Join(f.base(), name)
		raw, e := os.ReadFile(file)
		if e != nil || !bytes.Contains(raw, []byte(ref.ReceiptSHA256)) {
			t.Fatal("record does not carry the disposal reference", name, e)
		}
		if e = os.WriteFile(file, bytes.ReplaceAll(raw, []byte(ref.ReceiptSHA256), []byte(substitute)), 0600); e != nil {
			t.Fatal(e)
		}
	}
	_, e := InspectRecoveryInventory(context.Background(), f.q)
	requireInventoryRefusal(t, e, "collection_resume_disposal_"+DisposalBindingSubstituted)
}

// TestRebootInventoryRefusesVersionTwoCollectionWithoutDisposalReceipt claims
// a disposal of an attempt whose copy is still quarantined: the store accepts
// any well-formed reference, the inventory finds no typed receipt.
func TestRebootInventoryRefusesVersionTwoCollectionWithoutDisposalReceipt(t *testing.T) {
	f := newRetiredResumeInventory(t, false, false)
	retry := f.launchRetry(t)
	forged := checkpoint.ResumeRetirementDisposalReference{Version: 1, OperationID: strings.Repeat("7", 32), RetirementSHA256: f.retired.StoreRetirement().SHA256(), ReceiptSHA256: strings.Repeat("8", 64), DisposedAt: f.retired.CompletedAt.Add(time.Second)}
	f.collectAfterRetry(t, retry, []checkpoint.ResumeRetirementDisposalReference{forged})
	inventoryHistoricalCollectionGroup(t, &f.q, 61002)
	_, e := InspectRecoveryInventory(context.Background(), f.q)
	requireInventoryRefusal(t, e, "collection_resume_disposal_"+DisposalBindingMissing)
}

// TestRebootInventoryRefusesRetiredOwnershipWithoutCollection pins that the
// version 2 retired phase is accepted only as a completed collection's
// ownership: retiring after disposals without collecting stays refused.
func TestRebootInventoryRefusesRetiredOwnershipWithoutCollection(t *testing.T) {
	f := newRetiredResumeInventory(t, false, true)
	retry := f.launchRetry(t)
	ctx := context.Background()
	var resumed ResumeResult
	readInventoryRecord(t, filepath.Join(f.base(), "persistent-checkpoints", retry.Identity.OperationID+".resumed.json"), &resumed)
	m := retry.Manifest
	store, e := openTestOwnedCheckpointStore(filepath.Join(f.base(), "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	exit := checkpoint.ExitProof{Runtime: resumed.Runtime, ReceiptSHA256: strings.Repeat("d", 64), ExitedAt: resumed.CompletedAt.Add(time.Second)}
	if _, e = store.RecordResumeExit(ctx, m.CheckpointID, m.SHA256(), retry.ResumeIdentity(), exit); e != nil {
		t.Fatal("record retry exit", e)
	}
	inventoryJSON(t, f.q.FleetProfile.Workspace, "fleet/"+f.q.Owners[0].OwnerOperationID+"/persistent-checkpoints/"+retry.Identity.OperationID+".resume-exited.json", exit)
	if _, e = store.RetireAfterResumeDisposals(ctx, m.CheckpointID, m.SHA256(), []checkpoint.ResumeRetirementDisposalReference{f.disposed.StoreDisposal()}); e != nil {
		t.Fatal("retire after disposals", e)
	}
	store.Close() // release the fixture's owner lock before the inventory reads
	_, e = InspectRecoveryInventory(context.Background(), f.q)
	requireInventoryRefusal(t, e, "retirement after resume disposals without exact collection")
}
