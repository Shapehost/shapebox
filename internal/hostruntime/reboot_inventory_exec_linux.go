//go:build linux

package hostruntime

import (
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"strings"
)

// inspectGuestExec consumes the held snapshot only. In particular it must not
// call execInventory: that live reader expires private output and writes records.
// An intent without a result remains an unknown outcome, never execution proof.
func (s *recoveryInventorySnapshot) inspectGuestExec(owner RecoveryOwnerProfile, prepared map[string]PersistentOwnership, routes map[string]RecoveryFleetRoute) error {
	base := "fleet/" + owner.OwnerOperationID + "/guest-exec"
	if directory, ok := s.dirs[base]; ok && (directory.UID != 0 || directory.Mode != 0700) {
		return inventoryFailure("guest exec directory identity")
	}
	intents := map[string]guestExecIntent{}
	records := map[string]map[string]string{}
	for name, file := range s.files {
		if !strings.HasPrefix(name, base+"/") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(name, base+"/"), ".")
		if len(parts) != 3 || !operationPattern.MatchString(parts[0]) || parts[2] != "json" || (parts[1] != "intent" && parts[1] != "result" && parts[1] != "expired") || file.node.Size > 65536 {
			return inventoryFailure("guest exec record name or bound")
		}
		if records[parts[0]] == nil {
			records[parts[0]] = map[string]string{}
		}
		records[parts[0]][parts[1]] = name
		if len(records) > guestExecLimit {
			return inventoryFailure("guest exec permanent identity bound")
		}
		if parts[1] == "intent" {
			var in guestExecIntent
			if e := s.consume(name, "intent", owner.OwnerOperationID, &in); e != nil {
				return e
			}
			route, ok := routes[in.StartOperationID]
			p, has := prepared[in.StartOperationID]
			if in.Version != 1 || in.RequestWindowUnix != 0 || in.ExecID != parts[0] || !digestPattern.MatchString(in.CommandSHA256) || !checkpointTime(in.StartedAt) || !checkpointTime(in.RetainUntil) || !in.RetainUntil.After(in.StartedAt) || !ok || route.Owner != owner.OwnerOperationID || !has || p.OperationID != in.StartOperationID {
				return inventoryFailure("guest exec intent binding")
			}
			intents[in.ExecID] = in
			s.edge("command_parent", name, "fleet/"+in.StartOperationID+".json")
		}
	}
	for id, phases := range records {
		in, ok := intents[id]
		if !ok {
			return inventoryFailure("guest exec result without intent")
		}
		for phase, name := range phases {
			if phase == "intent" {
				continue
			}
			var r guestexec.Result
			if e := s.consume(name, "result", owner.OwnerOperationID, &r); e != nil {
				return e
			}
			if r.Version != 1 || r.RetirementVersion != 0 || r.ExecID != id || r.CommandSHA256 != in.CommandSHA256 || !r.StartedAt.Equal(in.StartedAt) || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(in.StartedAt) || len(r.Stdout)+len(r.Stderr) > guestexec.MaxOutputBytes {
				return inventoryFailure("guest exec result binding")
			}
			if phase == "expired" {
				if r.Status != "rejected" || r.ErrorCode != "result_expired" || !r.CompletedAt.Equal(in.RetainUntil) || r.ExitCode != nil || r.TimedOut || r.Canceled || r.Truncated || len(r.Stdout)+len(r.Stderr) != 0 {
					return inventoryFailure("guest exec expiry binding")
				}
			} else {
				switch r.Status {
				case "completed":
					if r.ExitCode == nil || *r.ExitCode < -1 || *r.ExitCode > 255 || r.ErrorCode != "" {
						return inventoryFailure("guest exec completion shape")
					}
				case "unknown":
					if (r.ErrorCode != "transport_lost" && r.ErrorCode != "intent_without_result") || r.ExitCode != nil || r.TimedOut || r.Canceled || r.Truncated || len(r.Stdout)+len(r.Stderr) != 0 {
						return inventoryFailure("guest exec unknown shape")
					}
				default:
					return inventoryFailure("guest exec unsupported outcome")
				}
			}
			s.edge("command_parent", name, phases["intent"])
		}
	}
	return nil
}

// inspectGuestExecJobs consumes the held snapshot of the long-running job
// start journal. Like inspectGuestExec it never calls the live reader
// (guestJobInventory removes expired intents). An intent proves only that a
// start may have been sent; it carries no output or outcome.
func (s *recoveryInventorySnapshot) inspectGuestExecJobs(owner RecoveryOwnerProfile, prepared map[string]PersistentOwnership, routes map[string]RecoveryFleetRoute) error {
	base := "fleet/" + owner.OwnerOperationID + "/guest-exec-jobs"
	if directory, ok := s.dirs[base]; ok && (directory.UID != 0 || directory.Mode != 0700) {
		return inventoryFailure("guest exec job directory identity")
	}
	count := 0
	for name, file := range s.files {
		if !strings.HasPrefix(name, base+"/") {
			continue
		}
		match := guestJobFile.FindStringSubmatch(strings.TrimPrefix(name, base+"/"))
		if match == nil || file.node.Size > 65536 {
			return inventoryFailure("guest exec job record name or bound")
		}
		if count++; count > guestJobLimit {
			return inventoryFailure("guest exec job identity bound")
		}
		var in guestJobIntent
		if e := s.consume(name, "intent", owner.OwnerOperationID, &in); e != nil {
			return e
		}
		route, ok := routes[in.StartOperationID]
		p, has := prepared[in.StartOperationID]
		if in.Version != 1 || in.JobID != match[1] || !digestPattern.MatchString(in.CommandSHA256) || !guestEpochPattern.MatchString(in.AgentEpoch) || !checkpointTime(in.StartedAt) || !checkpointTime(in.RetainUntil) || !in.RetainUntil.After(in.StartedAt) || !ok || route.Owner != owner.OwnerOperationID || !has || p.OperationID != in.StartOperationID {
			return inventoryFailure("guest exec job intent binding")
		}
		s.edge("command_parent", name, "fleet/"+in.StartOperationID+".json")
	}
	return nil
}
