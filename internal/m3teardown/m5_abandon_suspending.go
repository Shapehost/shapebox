package m3teardown

// The helper side of the w3pp-e4 abandon shape (AbandonSuspending, runbook
// M-C): what a suspend that stopped inside CaptureCheckpoint, after Pause
// and before any capture file, leaves below the source owner
// (persistent_checkpoint_manager.go Suspend, checkpoint_backend_linux.go
// CaptureCheckpoint):
//
//	persistent-checkpoints/<suspend>.suspend-intent.json   the retained intent
//	                                                       (no .suspended.json)
//	checkpoint-captures/<checkpoint>/                      created, empty
//	<jail>/checkpoint-<checkpoint>-memory.bin              Firecracker's
//	<jail>/checkpoint-<checkpoint>-state.bin               snapshot outputs
//
// and nothing else that names the checkpoint or the suspend: no checkpoint
// manifest or ownership record (observe-ownership: owner=none), no capture
// file, no resume record. The owner's launch records (E.1's prepared and
// launched ownership) are the only persistent-ownership entries.
//
// The intent's bytes were never printed, so they are bound by content: the
// file must decode (JSON, numbers exact) to exactly the suspend command the
// control plane issued (checkpoint-1.json suspend_command: every source,
// compatibility, network and resource field, issued_at), which is the value
// the helper wrote with writeExclusive. Plan records its digest in the lab
// inventory; 02q and 09a require the same bytes.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
)

// suspendIntentRel, suspendCaptureRel are owner-relative.
func suspendIntentRel(a *AbandonSpec) string {
	return "persistent-checkpoints/" + a.SuspendOp + ".suspend-intent.json"
}

func suspendCaptureRel(a *AbandonSpec) string { return "checkpoint-captures/" + a.Checkpoint }

// snapshotOutputs are the jail-relative names of Firecracker's outputs.
func snapshotOutputs(a *AbandonSpec) (memory, state string) {
	return "checkpoint-" + a.Checkpoint + "-memory.bin", "checkpoint-" + a.Checkpoint + "-state.bin"
}

// children lists the direct children of dir in inv, sorted.
func children(inv Inventory, dir string) []string {
	out := []string{}
	for k := range inv {
		if strings.HasPrefix(k, dir+"/") && !strings.Contains(strings.TrimPrefix(k, dir+"/"), "/") {
			out = append(out, strings.TrimPrefix(k, dir+"/"))
		}
	}
	sort.Strings(out)
	return out
}

// suspendingShape is abandonShape for AbandonSuspending: the owner and its
// route are the only fleet entries, the owner holds exactly the bound launch
// records, the retained intent, the empty capture directory and the two
// snapshot outputs in its jail, and no other path below it names the
// checkpoint or the suspend.
func suspendingShape(inv Inventory, fleet string, a *AbandonSpec) error {
	w := fleet + "/" + a.Owner
	differs := func(rel string) error {
		return fmt.Errorf("refusing: the abandoned shape differs at %s (abandon %s)", rel, a.Name)
	}
	if got, want := children(inv, fleet), []string{a.Owner, a.Owner + ".json"}; !reflect.DeepEqual(got, want) {
		return fmt.Errorf("refusing: the fleet holds %v, not exactly the abandoned owner and its route (abandon %s)", got, a.Name)
	}
	if inv[w].Kind != "dir" || inv[fleet+"/"+a.Owner+".json"].Kind != "file" {
		return differs(w)
	}
	uid, gid, bound := a.jailIDs()
	if len(a.OwnerRecords) == 0 || a.SnapshotMemoryBytes <= 0 || a.SnapshotStateMaxBytes <= 0 || !bound || (a.LiveVMM != nil) == (a.Cold != nil) {
		return fmt.Errorf("refusing: the abandon shape %s binds no owner record, snapshot output, or exactly one of a live VMM and a post-reset form", a.Name)
	}
	ownership := []string{}
	for _, r := range a.OwnerRecords {
		if !strings.HasPrefix(r, "persistent-ownership/") || inv[w+"/"+r].Kind != "file" {
			return differs(w + "/" + r)
		}
		ownership = append(ownership, strings.TrimPrefix(r, "persistent-ownership/"))
	}
	sort.Strings(ownership)
	if got := children(inv, w+"/persistent-ownership"); !reflect.DeepEqual(got, ownership) {
		return fmt.Errorf("refusing: the owner's persistent-ownership holds %v, not exactly %v (abandon %s)", got, ownership, a.Name)
	}
	intent, capture := w+"/"+suspendIntentRel(a), w+"/"+suspendCaptureRel(a)
	if inv[intent].Kind != "file" {
		return differs(intent)
	}
	if got := children(inv, w+"/persistent-checkpoints"); !reflect.DeepEqual(got, []string{a.SuspendOp + ".suspend-intent.json"}) {
		return fmt.Errorf("refusing: persistent-checkpoints holds %v, not exactly the retained suspend intent (a receipt or a resume record means another state; abandon %s)", got, a.Name)
	}
	if inv[capture].Kind != "dir" || !reflect.DeepEqual(children(inv, w+"/checkpoint-captures"), []string{a.Checkpoint}) || len(children(inv, capture)) != 0 {
		return fmt.Errorf("refusing: the capture directory %s is not the one empty directory CaptureCheckpoint made (abandon %s)", capture, a.Name)
	}
	jail := abandonJail(fleet, a)
	memName, stateName := snapshotOutputs(a)
	output := func(rel string, ok func(int64) bool) error {
		r := inv[rel]
		if r.Kind != "file" || r.UID != uid || r.GID != gid || r.Mode&0o022 != 0 || !ok(r.Size) {
			return fmt.Errorf("refusing: the snapshot output %s is not Firecracker's (%s %d:%d %o %d bytes; abandon %s)", rel, r.Kind, r.UID, r.GID, r.Mode, r.Size, a.Name)
		}
		return nil
	}
	if err := output(jail+"/"+memName, func(n int64) bool { return n == a.SnapshotMemoryBytes }); err != nil {
		return err
	}
	if err := output(jail+"/"+stateName, func(n int64) bool {
		// The post-reset form binds the size M-C r2 observed exactly.
		return n > 0 && n <= a.SnapshotStateMaxBytes && (a.Cold == nil || n == a.Cold.SnapshotStateBytes)
	}); err != nil {
		return err
	}
	allowed := map[string]bool{intent: true, capture: true, jail + "/" + memName: true, jail + "/" + stateName: true}
	for rel := range inv {
		if !under(rel, w) || allowed[rel] {
			continue
		}
		if strings.Contains(rel, a.Checkpoint) || strings.Contains(rel, a.SuspendOp) {
			return fmt.Errorf("refusing: a path names the checkpoint or the suspend beyond the bound shape: %s (abandon %s)", rel, a.Name)
		}
	}
	return nil
}

// checkSuspendIntent reads the retained intent at plan and requires it to
// decode to exactly the bound suspend command.
func (e *Env) checkSuspendIntent(inv Inventory, a *AbandonSpec) error {
	rel := workspaceRel + "/fleet/" + a.Owner + "/" + suspendIntentRel(a)
	r := inv[rel]
	if r.Kind != "file" || r.UID != e.RootUID || r.Mode != 0o600 || r.Size > 1<<20 {
		return fmt.Errorf("refusing: the retained suspend intent is not the helper's root 0600 journal record: %s", rel)
	}
	if a.Cold != nil && r.Size != a.Cold.SuspendIntentBytes {
		return fmt.Errorf("refusing: the retained suspend intent %s is %d bytes, not the %d M-C r2 observed (abandon %s)", rel, r.Size, a.Cold.SuspendIntentBytes, a.Name)
	}
	raw, err := e.readSmallBounded(labMount()+"/"+rel, r)
	if err != nil {
		return err
	}
	got, err := exactJSON(raw)
	if err != nil {
		return fmt.Errorf("refusing: the retained suspend intent is not one JSON value: %w", err)
	}
	want, err := exactJSON([]byte(a.SuspendCommand))
	if err != nil {
		return fmt.Errorf("the bound suspend command is not one JSON value: %w", err)
	}
	if !reflect.DeepEqual(got, want) {
		return fmt.Errorf("refusing: the retained suspend intent %s differs from the control plane's suspend command (abandon %s)", rel, a.Name)
	}
	return nil
}

// exactJSON decodes one JSON value with exact numbers and nothing after it.
func exactJSON(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data after the JSON value")
	}
	return v, nil
}

// abandonNoStages refuses the lab stages a suspending shape never made: F.0
// (delivery), F.2 (the G4 fault record) and H.1 (handoff) never ran, so no
// such work directory may exist under the lab root.
func (e *Env) abandonNoStages(a *AbandonSpec) error {
	if ok, err := exists(e.path(LabRoot)); err != nil || !ok {
		return err
	}
	names, err := readNames(e.path(LabRoot))
	if err != nil {
		return err
	}
	for _, n := range names {
		if n == "m5-g4-fault" || strings.HasPrefix(n, "m5-delivery-") || strings.HasPrefix(n, "m5-handoff-") {
			return fmt.Errorf("refusing: %s/%s exists, but the abandoned shape %s ran no F.0, F.2 or H.1 (a stage means another state)", LabRoot, n, a.Name)
		}
	}
	return nil
}
