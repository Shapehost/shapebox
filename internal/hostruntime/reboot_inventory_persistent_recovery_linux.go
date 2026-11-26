//go:build linux

package hostruntime

import (
	"reflect"
	"strings"
)

// persistentRecoveryFamily is the operator dead-owner recovery journal
// (persistent_recovery.go). RecoverStopped writes, for one started runtime
// whose helper owner was lost, in this order and each fsynced:
//
//   - persistent-recovery/<start>.intent.json: persistentRecoveryIntent
//     (version 1, scope persistent_linux_recovery_intent, the request, the
//     start's profile hash and the prepared record's hash);
//   - persistent-recovery/<start>.receipt.json: RecoveryReceipt, after the
//     cleanup proof (cgroup removed, disks preserved);
//   - persistent/<start>.stopped.json: exactly the receipt's Status.
//
// The inventory accepts the family only as that closed triple and checks,
// from the captured bytes, every binding validRecoveryReceipt checks: the
// intent is exactly the one RecoverStopped derives from the retained start
// and prepared records, the receipt is valid for that intent and start, and
// the stopped record equals the receipt's status. The recovery is therefore
// an ordinary terminal stop with recovery provenance; the retained runtime
// tree (disks, pins, jail) is bound exactly as for any stopped runtime.
//
// An intent without its receipt, or a receipt whose stopped record is
// missing, refuses with RecoveryRefusalUnfinishedDeadOwnerRecovery: only a
// live RecoverStopped replay on the old boot may prove cleanup again and
// finish it. Any other name, a substituted record or a recovery of a start
// that is not this owner's retained, prepared and launched runtime refuses
// with RecoveryRefusalDeadOwnerRecoveryRecord.
const persistentRecoveryFamily = "persistent-recovery"

func (s *recoveryInventorySnapshot) inspectPersistentRecovery(owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute, intents, starts, stops map[string]PersistentStatus, prepared map[string]PersistentOwnership, launched map[string]LaunchedOwnership) error {
	base := "fleet/" + owner.OwnerOperationID + "/" + persistentRecoveryFamily
	directory, exists := s.dirs[base]
	if !exists {
		return nil
	}
	if directory.UID != 0 || directory.Mode != 0700 {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: base}
	}
	for name := range s.dirs {
		if strings.HasPrefix(name, base+"/") {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: name}
		}
	}
	phases := map[string]map[string]string{}
	for name := range s.files {
		if !strings.HasPrefix(name, base+"/") {
			continue
		}
		leaf := strings.TrimPrefix(name, base+"/")
		id, suffix := "", ""
		for _, candidate := range []string{".intent.json", ".receipt.json"} {
			if trimmed := strings.TrimSuffix(leaf, candidate); trimmed != leaf {
				id, suffix = trimmed, candidate
			}
		}
		if !operationPattern.MatchString(id) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: name}
		}
		if phases[id] == nil {
			phases[id] = map[string]string{}
		}
		phases[id][suffix] = name
	}
	for id, records := range phases {
		intentPath, hasIntent := records[".intent.json"]
		receiptPath, hasReceipt := records[".receipt.json"]
		if !hasIntent {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: receiptPath}
		}
		var intent persistentRecoveryIntent
		if s.consume(intentPath, "intent", owner.OwnerOperationID, &intent) != nil {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: intentPath}
		}
		route, routed := routes[id]
		started, hasStart := starts[id]
		start, hasStartIntent := intents[id]
		p, hasPrepared := prepared[id]
		l, hasLaunched := launched[id]
		if !routed || route.Owner != owner.OwnerOperationID || !hasStart || !hasStartIntent || !hasPrepared || !hasLaunched || l.Validate(p) != nil || !start.StartedAt.Equal(started.StartedAt) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: intentPath}
		}
		preparedHash, e := p.SHA256()
		if e != nil {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: intentPath}
		}
		want := persistentRecoveryIntent{Version: 1, Scope: "persistent_linux_recovery_intent", RecoveryRequest: RecoveryRequest{OperationID: id, CommandSHA256: started.CommandSHA256, RecoveryID: intent.RecoveryID}, ProfileSHA256: started.ProfileSHA256, PreparedSHA256: preparedHash}
		if !intent.RecoveryRequest.Valid() || intent != want || started.CommandSHA256 != route.CommandSHA256 || started.ProfileSHA256 != owner.ProfileSHA256 {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: intentPath}
		}
		s.edge("command_parent", intentPath, s.routePath(id))
		s.edge("command_parent", intentPath, "fleet/"+owner.OwnerOperationID+"/persistent-ownership/"+id+".prepared.json")
		if !hasReceipt {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedDeadOwnerRecovery, Path: intentPath}
		}
		var receipt RecoveryReceipt
		if s.consume(receiptPath, "result", owner.OwnerOperationID, &receipt) != nil || !validRecoveryReceipt(receipt, intent, started) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: receiptPath}
		}
		s.edge("command_parent", receiptPath, intentPath)
		stopped, hasStop := stops[id]
		if !hasStop {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedDeadOwnerRecovery, Path: receiptPath}
		}
		if !reflect.DeepEqual(stopped, receipt.Status) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeadOwnerRecoveryRecord, Path: "fleet/" + owner.OwnerOperationID + "/persistent/" + id + ".stopped.json"}
		}
		s.edge("command_parent", "fleet/"+owner.OwnerOperationID+"/persistent/"+id+".stopped.json", receiptPath)
	}
	return nil
}
