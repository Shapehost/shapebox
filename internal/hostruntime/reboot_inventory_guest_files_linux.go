//go:build linux

package hostruntime

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
)

// guestFileFamily is the owner's guest file journal (guest_file.go). Its
// only writer, PersistentManager.File with fileExpireAt, keeps per file ID a
// permanent <id>.intent.json, then <id>.result.json, and after retention
// <id>.expired.json (it then removes the result).
const guestFileFamily = "guest-files"

// guestFileRetention bounds RetainUntil - StartedAt of a writer intent:
// RetainUntil is the command's ExpiresAt plus ResultLifetime, ExpiresAt is at
// most CommandLifetime after IssuedAt, and the writer starts no earlier than
// five seconds before IssuedAt (Command.ValidateAt).
const guestFileRetention = guestfile.CommandLifetime + guestfile.ResultLifetime + 5*time.Second

// guestFileErrorCodes are the codes guestfile.Result.ValidateFor accepts on
// an unknown or rejected result.
var guestFileErrorCodes = map[string]bool{
	"transport_lost": true, "intent_without_result": true, "outcome_unknown": true, "interrupted": true, "result_expired": true, "invalid_command": true, "unauthorized": true, "runtime_unavailable": true, "generation_mismatch": true, "busy": true, "transport_failed": true, "already_exists": true, "not_found": true, "not_regular": true, "unsafe_path": true, "too_large": true, "io_failed": true, "no_space": true, "timed_out": true, "canceled": true, "conflict": true,
}

// inspectGuestFiles accepts the guest file journal only as the closed output
// of its writer. It consumes the held snapshot and never calls the live
// fileInventory, which expires results and writes tombstones. From the
// captured bytes only:
//
//   - the directory is the writer's root-owned 0700 directory, without
//     nested directories, holding only <id>.{intent,result,expired}.json
//     records (root-owned 0600, bounded as the live reader bounds them);
//   - every record is the canonical encoding of its type, so it is exactly
//     what writeExclusive wrote;
//   - every intent is version 1 for its file ID, with a retention window the
//     writer can produce, and names a start route of this owner with a
//     prepared runtime of the old boot;
//   - a result names its intent's file and command hash. A completed result
//     has the shape ValidateFor requires of a put receipt or a get payload
//     (the intent records only the command hash, so the action is not
//     reconstructed); a rejected or unknown result carries no content and
//     a ValidateFor error code, and its completion time is the writer's host
//     time, not before the intent;
//   - an expiry tombstone equals byte for byte the one fileExpireAt derives
//     from its intent.
//
// A file ID is closed when it has a completed or rejected result or an
// expiry tombstone. An intent without either, an unknown result without a
// tombstone, and a record a crashed exclusive write left empty refuse with
// RecoveryRefusalUnfinishedGuestFile: the outcome is not known, and the
// control plane also refuses registration while its machine_files row is
// pending or unknown. Expiry closes the journal entry whatever the outcome
// was; the control plane row remains the authority on that outcome.
//
// Nothing here re-runs or resurrects a file operation: the records are only
// graph nodes, and the live writer never sends a file ID its journal holds.
func (s *recoveryInventorySnapshot) inspectGuestFiles(owner RecoveryOwnerProfile, prepared map[string]PersistentOwnership, routes map[string]RecoveryFleetRoute) error {
	base := "fleet/" + owner.OwnerOperationID + "/" + guestFileFamily
	directory, exists := s.dirs[base]
	if !exists {
		return nil
	}
	if directory.UID != 0 || directory.Mode != 0700 {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: base}
	}
	var nested []string
	for name := range s.dirs {
		if strings.HasPrefix(name, base+"/") {
			nested = append(nested, name)
		}
	}
	if len(nested) > 0 {
		sort.Strings(nested)
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: nested[0]}
	}
	records := map[string]map[string]string{}
	var names []string
	for name := range s.files {
		if strings.HasPrefix(name, base+"/") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		parts := strings.Split(strings.TrimPrefix(name, base+"/"), ".")
		if len(parts) != 3 || !operationPattern.MatchString(parts[0]) || parts[2] != "json" || (parts[1] != "intent" && parts[1] != "result" && parts[1] != "expired") || s.files[name].node.Size > 65536 {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: name}
		}
		if records[parts[0]] == nil {
			records[parts[0]] = map[string]string{}
		}
		records[parts[0]][parts[1]] = name
		if len(records) > guestFileLimit {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: name}
		}
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if e := s.inspectGuestFile(owner, base, id, records[id], prepared, routes); e != nil {
			return e
		}
	}
	return nil
}

// inspectGuestFile checks the records of one file ID; see inspectGuestFiles.
func (s *recoveryInventorySnapshot) inspectGuestFile(owner RecoveryOwnerProfile, base, id string, phases map[string]string, prepared map[string]PersistentOwnership, routes map[string]RecoveryFleetRoute) error {
	intent, ok := phases["intent"]
	if !ok {
		for _, phase := range []string{"result", "expired"} {
			if name, ok := phases[phase]; ok {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileBinding, Path: name}
			}
		}
	}
	var in guestFileIntent
	if e := s.consumeGuestFile(intent, "intent", owner, &in); e != nil {
		return e
	}
	if in.Version != 1 || in.FileID != id || !digestPattern.MatchString(in.CommandSHA256) || !operationPattern.MatchString(in.StartOperationID) || !checkpointTime(in.StartedAt) || !checkpointTime(in.RetainUntil) || !in.RetainUntil.After(in.StartedAt) || in.RetainUntil.Sub(in.StartedAt) > guestFileRetention {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: intent}
	}
	route, routed := routes[in.StartOperationID]
	p, has := prepared[in.StartOperationID]
	if !routed || route.Owner != owner.OwnerOperationID || !has || p.OperationID != in.StartOperationID {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileBinding, Path: intent}
	}
	s.edge("command_parent", intent, s.routePath(in.StartOperationID))
	expired, hasExpired := phases["expired"]
	if hasExpired {
		var r guestfile.Result
		if e := s.consumeGuestFile(expired, "result", owner, &r); e != nil {
			return e
		}
		// fileExpireAt derives the tombstone from the intent alone.
		want, e := json.Marshal(guestfile.Result{Version: 1, FileID: in.FileID, CommandSHA256: in.CommandSHA256, Status: "rejected", ErrorCode: "result_expired", StartedAt: in.StartedAt, CompletedAt: in.RetainUntil})
		if e != nil || !bytes.Equal(s.files[expired].raw, want) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileBinding, Path: expired}
		}
		s.edge("command_parent", expired, intent)
	}
	result, hasResult := phases["result"]
	if !hasResult {
		if !hasExpired {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedGuestFile, Path: intent}
		}
		return nil
	}
	// fileExpireAt removes the result inode it finds beside a validated
	// tombstone even when a crashed exclusive write left it empty; if it
	// stops before the removal, that empty record is its output.
	if f := s.files[result]; hasExpired && f != nil && len(f.raw) == 0 && f.raw != nil {
		if s.consume(result, "result", owner.OwnerOperationID, nil) != nil {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: result}
		}
		s.edge("command_parent", result, intent)
		return nil
	}
	var r guestfile.Result
	if e := s.consumeGuestFile(result, "result", owner, &r); e != nil {
		return e
	}
	if r.Version != 1 || r.FileID != in.FileID || r.CommandSHA256 != in.CommandSHA256 {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileBinding, Path: result}
	}
	if !guestFileResultShape(in, r) {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: result}
	}
	// An unknown outcome is closed only by expiry (fileExpireAt leaves the
	// result beside the tombstone if it stops before removing it).
	if r.Status == "unknown" && !hasExpired {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedGuestFile, Path: result}
	}
	s.edge("command_parent", result, intent)
	return nil
}

// guestFileResultShape is the part of guestfile.Result.ValidateFor that does
// not need the command, plus the writer's own host completion time on every
// result it does not take verbatim from a completed guest response.
func guestFileResultShape(in guestFileIntent, r guestfile.Result) bool {
	if r.CompletedAt.IsZero() || (!r.StartedAt.IsZero() && r.CompletedAt.Before(r.StartedAt)) || r.Size < 0 || r.Size > guestfile.MaxFileBytes || len(r.Data) > guestfile.MaxFileBytes {
		return false
	}
	switch r.Status {
	case "completed":
		// Guest clock: only ordered against the guest's own start.
		if r.StartedAt.IsZero() || r.ErrorCode != "" || !digestPattern.MatchString(r.ContentSHA256) {
			return false
		}
		// A put receipt carries no bytes; a get result (and any empty
		// content) binds its exact size and content hash.
		if len(r.Data) > 0 || r.Size == 0 {
			return r.Size == len(r.Data) && r.ContentSHA256 == guestfile.ContentHash(r.Data)
		}
		return true
	case "unknown", "rejected":
		return r.Size == 0 && r.ContentSHA256 == "" && len(r.Data) == 0 && guestFileErrorCodes[r.ErrorCode] && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(in.StartedAt)
	}
	return false
}

// consumeGuestFile consumes one journal record as consume does, refusing
// with the guest file reasons: an empty record is the writer's interrupted
// exclusive write (writeExclusive truncates a failed write to zero bytes);
// any other record must decode and be its type's canonical encoding.
func (s *recoveryInventorySnapshot) consumeGuestFile(name, kind string, owner RecoveryOwnerProfile, out any) error {
	f := s.files[name]
	if f == nil || f.used || f.node.UID != 0 || f.node.Mode != 0600 || f.raw == nil {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: name}
	}
	if len(f.raw) == 0 {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedGuestFile, Path: name}
	}
	if decode(f.raw, out) != nil {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: name}
	}
	canonical, e := json.Marshal(out)
	if e != nil || !bytes.Equal(canonical, f.raw) {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalGuestFileRecord, Path: name}
	}
	return s.consume(name, kind, owner.OwnerOperationID, nil)
}
