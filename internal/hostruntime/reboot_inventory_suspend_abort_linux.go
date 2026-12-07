//go:build linux

package hostruntime

import (
	"sort"
	"strings"
)

// Settled suspend abort closure (CKP-105 S5a, docs/design/checkpoint-post-
// pause-recovery.md §5). A suspend that failed after its durable intent and
// was aborted back to running (S3, AbortSuspendReceipt) leaves exactly:
//
//   - persistent-checkpoints/<suspend>.suspend-intent.json, the retained
//     suspend intent, with no .suspended.json;
//   - persistent-checkpoints/<suspend>.suspend-abort-intent.json, the CP's
//     abort command, which embeds that intent;
//   - persistent-checkpoints/<suspend>.suspend-aborted.json, its receipt.
//
// The abort removed every RAM copy the suspend left (the jail snapshot
// outputs and the capture staging) and published nothing; the guest ran on in
// the same process. The owner is then the ordinary owner that was running at
// the reboot, and the existing route, preparation and launch closure applies
// to it. The inventory accepts the triple only as the closure the executor
// wrote:
//
//   - each record validates exactly as the live projection validates it, the
//     abort embeds the exact retained intent, and the receipt is the receipt
//     of that abort (ValidFor);
//   - the intent names this owner, project, machine, node, old generation
//     and old boot and the fleet's pinned artifacts (the suspend intent rules
//     of validateOwner);
//   - the receipt's runtime is the exact prepared and launched runtime of the
//     suspend's source, whose route is this owner's;
//   - the store holds no entry for the checkpoint ID, and no capture staging
//     remains for it; the checkpoint ID and suspend operation are used by no
//     other suspend, and no resume names the checkpoint.
//
// Any other suspend residue refuses with RecoveryRefusalSuspendUnsettled and
// the path of its intent: a suspend intent with neither a receipt nor a
// settled abort (after a reboot every such case is R4), or an abort intent
// without its receipt. A record that does not validate, or a triple that is
// not bound as above, refuses with its own typed reason.
//
// CKP-105 S5b adds the settled failure: the R4 residue disposal leaves the
// retained intent, persistent-checkpoints/<suspend>.suspend-dispose-intent.json
// and persistent-checkpoints/<suspend>.suspend-failed.json (and, when a helper
// crash ended an abort before its receipt, that abort intent). The disposal
// removed the RAM copies at rest; nothing was published and no guest ran on.
// The owner is a dead owner, which the existing route, preparation and launch
// closure accepts as an owner running at the reboot; its runtime is not
// matched (it was lost before the disposal). The inventory accepts the
// failure only bound to its exact retained intent, this owner's source route
// and a store and capture staging without any entry for its checkpoint.
type inventorySuspendAborts struct {
	intents   map[string]SuspendAbortCommand
	aborted   map[string]SuspendAbortResult
	disposals map[string]SuspendResidueDisposalCommand
	failed    map[string]SuspendResidueDisposalResult
}

func newInventorySuspendAborts() *inventorySuspendAborts {
	return &inventorySuspendAborts{intents: map[string]SuspendAbortCommand{}, aborted: map[string]SuspendAbortResult{}, disposals: map[string]SuspendResidueDisposalCommand{}, failed: map[string]SuspendResidueDisposalResult{}}
}

// parse classifies one persistent-checkpoints record. It reports false for a
// leaf that is not a suspend abort phase.
func (a *inventorySuspendAborts) parse(name, leaf string, owner RecoveryOwnerProfile, consume func(string, any) error) (bool, error) {
	refuse := func() (bool, error) {
		return true, &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendAbortRecord, Path: name}
	}
	switch {
	case strings.HasSuffix(leaf, suspendAbortIntentSuffix):
		var c SuspendAbortCommand
		if e := consume("intent", &c); e != nil {
			return true, e
		}
		s := c.Suspend()
		if !c.Valid() || leaf != s.Source.SuspendOperationID+suspendAbortIntentSuffix || s.Source.ProfileSHA256 != owner.ProfileSHA256 {
			return refuse()
		}
		a.intents[s.Source.SuspendOperationID] = c
	case strings.HasSuffix(leaf, suspendAbortReceiptSuffix):
		var r SuspendAbortResult
		if e := consume("result", &r); e != nil {
			return true, e
		}
		if !r.ValidFor(r.Command) || leaf != r.Command.Suspend().Source.SuspendOperationID+suspendAbortReceiptSuffix {
			return refuse()
		}
		a.aborted[r.Command.Suspend().Source.SuspendOperationID] = r
	case strings.HasSuffix(leaf, suspendDisposeIntentSuffix):
		var c SuspendResidueDisposalCommand
		if e := consume("intent", &c); e != nil {
			return true, e
		}
		s := c.Suspend()
		if !c.Valid() || leaf != s.Source.SuspendOperationID+suspendDisposeIntentSuffix || s.Source.ProfileSHA256 != owner.ProfileSHA256 {
			return true, &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendDisposalRecord, Path: name}
		}
		a.disposals[s.Source.SuspendOperationID] = c
	case strings.HasSuffix(leaf, suspendFailedSuffix):
		var r SuspendResidueDisposalResult
		if e := consume("result", &r); e != nil {
			return true, e
		}
		if !r.ValidFor(r.Command) || leaf != r.Command.Suspend().Source.SuspendOperationID+suspendFailedSuffix {
			return true, &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendDisposalRecord, Path: name}
		}
		a.failed[r.Command.Suspend().Source.SuspendOperationID] = r
	default:
		return false, nil
	}
	return true, nil
}

// inspectSuspendAborts binds every settled abort of one owner and removes its
// suspend from suspends: a settled suspend holds no checkpoint. It then
// refuses every suspend that is neither settled nor completed with the typed
// RecoveryRefusalSuspendUnsettled.
func (s *recoveryInventorySnapshot) inspectSuspendAborts(owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute, a *inventorySuspendAborts, suspends map[string]SuspendCommand, suspended map[string]SuspendResult, resumes map[string]ResumeCommand, prepared map[string]PersistentOwnership, launched map[string]LaunchedOwnership) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	checkpoints := base + "persistent-checkpoints/"
	ids := make([]string, 0, len(a.intents))
	for id := range a.intents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for id := range a.aborted {
		if _, ok := a.intents[id]; !ok {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendAbortBinding, Path: checkpoints + id + suspendAbortReceiptSuffix}
		}
	}
	settled := map[string]SuspendCommand{}
	// CKP-105 S5b: settled failures first; an abort intent beside one is the
	// abort a helper crash ended before its receipt.
	for id := range a.failed {
		if _, ok := a.disposals[id]; !ok {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendDisposalBinding, Path: checkpoints + id + suspendFailedSuffix}
		}
	}
	disposalIDs := make([]string, 0, len(a.disposals))
	for id := range a.disposals {
		disposalIDs = append(disposalIDs, id)
	}
	sort.Strings(disposalIDs)
	for _, id := range disposalIDs {
		c := a.disposals[id]
		intentPath := checkpoints + id + suspendIntentSuffix
		disposalPath := checkpoints + id + suspendDisposeIntentSuffix
		receiptPath := checkpoints + id + suspendFailedSuffix
		refuse := func(path string) error {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendDisposalBinding, Path: path}
		}
		intent, ok := suspends[id]
		if !ok || intent.SHA256() == "" || intent.SHA256() != c.Suspend().SHA256() {
			return refuse(disposalPath)
		}
		if _, done := suspended[id]; done {
			return refuse(disposalPath)
		}
		if _, done := a.aborted[id]; done {
			return refuse(disposalPath)
		}
		r, done := a.failed[id]
		if !done {
			// The disposal stopped before its receipt: not settled.
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendUnsettled, Path: intentPath}
		}
		if !r.ValidFor(c) {
			return refuse(receiptPath)
		}
		src := intent.Source
		sourceRoute, ok := routes[src.StartOperationID]
		if !ok || sourceRoute.Owner != owner.OwnerOperationID || sourceRoute.CommandSHA256 != src.StartCommandSHA256 {
			return refuse(receiptPath)
		}
		if err := s.settledSuspendStoreAbsent(base, intent.CheckpointID, refuse); err != nil {
			return err
		}
		settled[id] = intent
		s.edge("command_parent", intentPath, s.routePath(src.StartOperationID))
		if abort, ok := a.intents[id]; ok {
			if abort.Suspend().SHA256() != intent.SHA256() {
				return refuse(checkpoints + id + suspendAbortIntentSuffix)
			}
			s.edge("command_parent", checkpoints+id+suspendAbortIntentSuffix, intentPath)
		}
		s.edge("command_parent", disposalPath, intentPath)
		s.edge("command_parent", receiptPath, disposalPath)
	}
	for _, id := range ids {
		if _, failed := settled[id]; failed {
			continue
		}
		c := a.intents[id]
		intentPath := checkpoints + id + suspendIntentSuffix
		abortPath := checkpoints + id + suspendAbortIntentSuffix
		receiptPath := checkpoints + id + suspendAbortReceiptSuffix
		refuse := func(path string) error {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendAbortBinding, Path: path}
		}
		// The abort binds exactly its retained intent, which has no receipt.
		intent, ok := suspends[id]
		if !ok || intent.SHA256() == "" || intent.SHA256() != c.Suspend().SHA256() {
			return refuse(abortPath)
		}
		if _, done := suspended[id]; done {
			return refuse(abortPath)
		}
		r, done := a.aborted[id]
		if !done {
			// The abort stopped before its receipt: the suspend is not
			// settled (after a reboot the case is R4).
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendUnsettled, Path: intentPath}
		}
		if !r.ValidFor(c) {
			return refuse(receiptPath)
		}
		src := intent.Source
		sourceRoute, ok := routes[src.StartOperationID]
		if !ok || sourceRoute.Owner != owner.OwnerOperationID || sourceRoute.CommandSHA256 != src.StartCommandSHA256 {
			return refuse(receiptPath)
		}
		sourcePrepared, exists := prepared[src.StartOperationID]
		if !exists || !inventoryRuntimeMatches(r.Runtime, sourcePrepared, launched[src.StartOperationID]) {
			return refuse(receiptPath)
		}
		// Nothing was published and no capture remains: the store holds no
		// entry for the checkpoint ID (the R2 rule the abort checked twice).
		if err := s.settledSuspendStoreAbsent(base, intent.CheckpointID, refuse); err != nil {
			return err
		}
		settled[id] = intent
		s.edge("command_parent", intentPath, s.routePath(src.StartOperationID))
		s.edge("command_parent", abortPath, intentPath)
		s.edge("command_parent", receiptPath, abortPath)
	}
	// A settled suspend's operation and checkpoint are never reused (the
	// projection's rule): no other suspend names its checkpoint, and no
	// resume names it.
	used := map[string]bool{}
	for id, intent := range settled {
		if used[intent.CheckpointID] {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendAbortBinding, Path: checkpoints + id + suspendAbortReceiptSuffix}
		}
		used[intent.CheckpointID] = true
		for other, c := range suspends {
			if other != id && c.CheckpointID == intent.CheckpointID {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendAbortBinding, Path: checkpoints + other + suspendIntentSuffix}
			}
		}
		for other, c := range resumes {
			if c.Manifest.CheckpointID == intent.CheckpointID || c.Manifest.Source.SuspendOperationID == id {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendAbortBinding, Path: checkpoints + other + ".resume-intent.json"}
			}
		}
	}
	for id := range settled {
		delete(suspends, id)
	}
	// Every other suspend intent must have its receipt.
	unsettled := make([]string, 0)
	for id := range suspends {
		if _, ok := suspended[id]; !ok {
			unsettled = append(unsettled, id)
		}
	}
	if len(unsettled) != 0 {
		sort.Strings(unsettled)
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSuspendUnsettled, Path: checkpoints + unsettled[0] + suspendIntentSuffix}
	}
	return nil
}

// settledSuspendStoreAbsent refuses any store entry (the checkpoint's
// directory, a sibling record or a stage beneath it) and any capture staging
// for checkpoint id: a settled suspend published nothing and left no capture.
func (s *recoveryInventorySnapshot) settledSuspendStoreAbsent(base, id string, refuse func(string) error) error {
	store := base + "checkpoint-artifacts/" + id
	capture := base + "checkpoint-captures/" + id
	for name := range s.files {
		if name == store || strings.HasPrefix(name, store+".") || strings.HasPrefix(name, store+"/") || strings.HasPrefix(name, capture+"/") {
			return refuse(name)
		}
	}
	for name := range s.dirs {
		if name == store || strings.HasPrefix(name, store+"/") || name == capture || strings.HasPrefix(name, capture+"/") {
			return refuse(name)
		}
	}
	return nil
}
