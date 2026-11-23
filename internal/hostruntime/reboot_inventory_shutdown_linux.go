//go:build linux

package hostruntime

import (
	"reflect"
	"strings"
)

// Authorized-stop provenance. StopAuthorized (persistent_shutdown.go) writes
// fleet/<owner>/persistent-shutdown/<start>.<phase>.json through
// recordShutdown before and while it shuts the guest down, and only then
// stopLocked writes persistent/<start>.stop-intent.json and
// persistent/<start>.stopped.json, the latter carrying the final evidence S.
// Every journal write is exclusive and fsynced before the next step, and any
// failed write returns before stopLocked. So a durable stopped record with S
// implies every record below is durable, and is the only terminal state:
//
//   - <start>.intent.json: always; its evidence is S's identity only
//     (version, stop, start, start command hash, guest boot).
//   - <start>.request.json: exactly when S.RequestSHA256 is set; its evidence
//     is the intent plus S's agent epoch and request hash.
//   - <start>.fallback.json: written only when the process outlived the
//     shutdown wait. Required for forced_termination, forbidden for
//     guest_shutdown_observed, optional for unconfirmed_exit. Its evidence is
//     S before exit observation: outcome unconfirmed_exit, process not
//     exited, no exit code, not forced.
//
// Every other state refuses: records without a terminal stop (an interrupted
// or failed StopAuthorized, a checkpoint-resumed or transition runtime whose
// terminal is not an ordinary persistent stop), a terminal stop without S
// (another path finished the stop), a missing, extra or differing phase, and
// any other name. The adapter reads records only; it neither replays a stop
// nor infers guest or filesystem state beyond what S already records.
const persistentShutdownFamily = "persistent-shutdown"

// persistentDeletionFamily stays refused by name (RecoveryRefusalDeletedOwnerHistory).
const persistentDeletionFamily = "persistent-deletions"

// shutdownRecordBound bounds one record; ShutdownEvidence with both
// filesystem proofs encodes to well under 4 KiB.
const shutdownRecordBound = 65536

func shutdownIntentEvidence(s ShutdownEvidence) ShutdownEvidence {
	return ShutdownEvidence{Version: s.Version, StopOperationID: s.StopOperationID, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, GuestBootID: s.GuestBootID}
}

func shutdownRequestEvidence(s ShutdownEvidence) ShutdownEvidence {
	e := shutdownIntentEvidence(s)
	e.AgentEpoch = s.AgentEpoch
	e.RequestSHA256 = s.RequestSHA256
	return e
}

func shutdownFallbackEvidence(s ShutdownEvidence) ShutdownEvidence {
	e := s
	e.Outcome = "unconfirmed_exit"
	e.ProcessExited = false
	e.ExitCode = nil
	e.Forced = false
	return e
}

func (s *recoveryInventorySnapshot) inspectShutdownHistory(owner RecoveryOwnerProfile, stops map[string]PersistentStatus) error {
	base := "fleet/" + owner.OwnerOperationID + "/" + persistentShutdownFamily
	if directory, ok := s.dirs[base]; ok && (directory.UID != 0 || directory.Mode != 0700) {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalShutdownRecord, Path: base}
	}
	records := map[string]map[string]string{}
	for name, file := range s.files {
		if !strings.HasPrefix(name, base+"/") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(name, base+"/"), ".")
		if len(parts) != 3 || !operationPattern.MatchString(parts[0]) || parts[2] != "json" || (parts[1] != "intent" && parts[1] != "request" && parts[1] != "fallback") || file.node.Size > shutdownRecordBound {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalShutdownRecord, Path: name}
		}
		if records[parts[0]] == nil {
			records[parts[0]] = map[string]string{}
		}
		records[parts[0]][parts[1]] = name
	}
	for id, stop := range stops {
		if stop.Shutdown != nil && records[id] == nil {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalMissingShutdownProvenance, Path: "fleet/" + owner.OwnerOperationID + "/persistent/" + id + ".stopped.json"}
		}
	}
	for id, phases := range records {
		stop, ok := stops[id]
		if !ok || stop.Shutdown == nil {
			path := phases["intent"]
			for _, phase := range []string{"request", "fallback"} {
				if path == "" {
					path = phases[phase]
				}
			}
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedShutdown, Path: path}
		}
		final := *stop.Shutdown
		want := map[string]ShutdownEvidence{"intent": shutdownIntentEvidence(final)}
		if final.RequestSHA256 != "" {
			want["request"] = shutdownRequestEvidence(final)
		}
		switch final.Outcome {
		case "forced_termination":
			want["fallback"] = shutdownFallbackEvidence(final)
		case "unconfirmed_exit":
			if _, present := phases["fallback"]; present {
				want["fallback"] = shutdownFallbackEvidence(final)
			}
		}
		for phase := range want {
			if _, present := phases[phase]; !present {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalMissingShutdownProvenance, Path: base + "/" + id + "." + phase + ".json"}
			}
		}
		for phase, name := range phases {
			expected, allowed := want[phase]
			if !allowed {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalShutdownRecord, Path: name}
			}
			var record shutdownRecord
			if e := s.consume(name, "intent", owner.OwnerOperationID, &record); e != nil {
				return e
			}
			if record.Version != 1 || record.Phase != phase || !reflect.DeepEqual(record.Evidence, expected) {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalShutdownRecord, Path: name}
			}
			s.edge("command_parent", name, "fleet/"+id+".json")
		}
	}
	return nil
}
