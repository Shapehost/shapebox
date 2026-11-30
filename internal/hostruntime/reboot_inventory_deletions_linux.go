//go:build linux

package hostruntime

import (
	"bytes"
	"encoding/json"
	"path"
	"strings"
)

// Deleted-owner adapter (CKP-99, CKP-06 slice D1; design
// docs/reboot-deleted-owner-registration.md §1). The only writer is
// PersistentManager.deleteLocked (persistent_delete.go), keyed by the
// machine's current operation H (the head) and run under the owner's profile
// lock:
//
//  1. every member of members(H) is stopped; a linked member is launched and
//     retired, and its predecessor's tree is already absent;
//  2. mkdir persistent-deletions (root, 0700) and fsync the owner directory;
//  3. write H.intent.json (writeExclusive: json.Marshal, file and directory
//     fsync; a failed write or data fsync empties the file);
//  4. remove every member's persistent-disks/<m> tree and prove it absent;
//  5. write H.receipt.json, byte-equal to the intent.
//
// So the only closed state is exactly one byte-equal pair with no
// persistent-disks entry left. An empty directory, an intent alone, or an
// empty or torn record is a delete that did not finish
// (RecoveryRefusalUnfinishedDeletion). Every other shape is one the writer
// cannot leave (RecoveryRefusalDeletionRecord). A completed pair beside any
// family outside the version 1 allowlist refuses
// RecoveryRefusalDeletedOwnerHistory (decision B). The adapter reads records
// only; it neither completes a delete nor infers that cgroups or namespaces
// are absent (they died with the old boot).

// deletedOwnerFamilies is the version 1 family allowlist of a deleted owner
// (design §2.4, decision B). Any other family beside a completed delete pair
// refuses RecoveryRefusalDeletedOwnerHistory: checkpoint, transition, resume,
// cleanup, cold, recovery, restore, exec-retirement, guest-file and restart
// history needs its own composition with the delete closure.
var deletedOwnerFamilies = map[string]bool{
	"persistent":                true,
	"persistent-lineage":        true,
	"persistent-ownership":      true,
	"persistent-disks":          true,
	persistentShutdownFamily:    true,
	"guest-exec":                true,
	"guest-exec-jobs":           true,
	fleetRetiredRouteFamily:     true,
	tenantNetworkReleasedFamily: true,
	persistentDeletionFamily:    true,
}

// deletionRecordBound is the writer's journal bound (readJournalMode).
const deletionRecordBound = 65536

// inventoryDeletedOwner is an owner bound to its completed delete.
type inventoryDeletedOwner struct {
	head    string
	receipt DeleteReceipt
}

// removed reports a prepared runtime whose persistent-disks tree the
// completed delete removed. The design requires every prepared runtime of
// the owner absent, members and non-members alike (§1.2).
func (d *inventoryDeletedOwner) removed(string) bool { return d != nil }

// inspectDeletion validates the owner's persistent-deletions family against
// the records the walk already parsed (routes, stops, restart lineage). It
// returns nil when the owner holds no deletion history.
func (s *recoveryInventorySnapshot) inspectDeletion(owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute, stops map[string]PersistentStatus, restarts map[string]map[string]restartRecord) (*inventoryDeletedOwner, error) {
	base := "fleet/" + owner.OwnerOperationID + "/"
	family := base + persistentDeletionFamily
	directory, exists := s.dirs[family]
	if !exists {
		return nil, nil
	}
	record := func(name string) error {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeletionRecord, Path: name}
	}
	unfinished := func(name string) error {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedDeletion, Path: name}
	}
	if directory.UID != 0 || directory.Mode != 0700 || (directory.GID != 0 && directory.GID != owner.Directory.GID) {
		return nil, record(family)
	}
	for name := range s.dirs {
		if strings.HasPrefix(name, family+"/") {
			return nil, record(name)
		}
	}
	type pair struct{ intent, receipt string }
	pairs := map[string]*pair{}
	for name, f := range s.files {
		if !strings.HasPrefix(name, family+"/") {
			continue
		}
		leaf := path.Base(name)
		var id, phase string
		switch {
		case strings.HasSuffix(leaf, ".intent.json"):
			id, phase = strings.TrimSuffix(leaf, ".intent.json"), "intent"
		case strings.HasSuffix(leaf, ".receipt.json"):
			id, phase = strings.TrimSuffix(leaf, ".receipt.json"), "receipt"
		}
		if phase == "" || !operationPattern.MatchString(id) || f.raw == nil || f.node.UID != 0 || f.node.Mode != 0600 || f.node.Links != 1 || f.node.Size > deletionRecordBound {
			return nil, record(name)
		}
		if pairs[id] == nil {
			pairs[id] = &pair{}
		}
		if phase == "intent" {
			pairs[id].intent = name
		} else {
			pairs[id].receipt = name
		}
	}
	if len(pairs) == 0 {
		return nil, unfinished(family)
	}
	if len(pairs) != 1 {
		return nil, record(family)
	}
	var head string
	var p *pair
	for id, v := range pairs {
		head, p = id, v
	}
	if p.intent == "" {
		return nil, record(p.receipt)
	}
	// decodeRecord accepts only the writer's canonical encoding. An empty or
	// undecodable record is torn (writeExclusive empties a record whose write
	// or data fsync failed); a decodable record that is not the canonical
	// encoding of a valid receipt of this head is a substitution.
	decodeRecord := func(name string) (DeleteReceipt, error) {
		var r DeleteReceipt
		raw := s.files[name].raw
		if decode(raw, &r) != nil {
			return r, unfinished(name)
		}
		canonical, e := json.Marshal(r)
		if e != nil || !bytes.Equal(canonical, raw) || !r.Valid() || r.OriginalOperationID != head {
			return r, record(name)
		}
		return r, nil
	}
	intent, e := decodeRecord(p.intent)
	if e != nil {
		return nil, e
	}
	if p.receipt == "" {
		return nil, unfinished(p.intent)
	}
	receipt, e := decodeRecord(p.receipt)
	if e != nil {
		return nil, e
	}
	if intent != receipt || !bytes.Equal(s.files[p.intent].raw, s.files[p.receipt].raw) {
		return nil, record(p.receipt)
	}
	route, ok := routes[head]
	if !ok || route.Owner != owner.OwnerOperationID || receipt.CommandSHA256 != route.CommandSHA256 || receipt.ProfileSHA256 != owner.ProfileSHA256 || !operationPattern.MatchString(receipt.DeleteOperationID) {
		return nil, record(p.receipt)
	}
	// The delete operation is a control-plane operation of its own: never
	// the owner, the head or any route of the root.
	if _, routed := routes[receipt.DeleteOperationID]; routed || receipt.DeleteOperationID == owner.OwnerOperationID {
		return nil, record(p.receipt)
	}
	// members(H) with the writer's own rule: H is not consumed by a
	// successor, and the chain follows each restart intent to its
	// predecessor. Every member is a stopped start of this owner.
	for _, phases := range restarts {
		if phases[".intent.json"].Spec.PreviousOperationID == head {
			return nil, record(p.receipt)
		}
	}
	members := []string{head}
	for id := head; len(members) <= 1024; {
		phases, linked := restarts[id]
		if !linked {
			break
		}
		id = phases[".intent.json"].Spec.PreviousOperationID
		members = append(members, id)
	}
	if len(members) > 1024 {
		return nil, record(p.receipt)
	}
	for _, id := range members {
		stop, stopped := stops[id]
		r, routed := routes[id]
		if !stopped || !routed || r.Owner != owner.OwnerOperationID || stop.State != "stopped" || stop.CommandSHA256 != r.CommandSHA256 {
			return nil, record(p.receipt)
		}
	}
	if stopped := stops[head].StoppedAt; stopped == nil || receipt.DeletedAt.Before(*stopped) {
		return nil, record(p.receipt)
	}
	// Both authorities over one owner: a delete and an ordinary cleanup.
	if _, cleaned := s.dirs[base+ordinaryCleanupFamily]; cleaned {
		return nil, record(base + ordinaryCleanupFamily)
	}
	// The writer proved every member's tree absent before the receipt; a
	// remaining entry is a crash before the receipt or a substitution.
	disks := base + "persistent-disks/"
	for name := range s.dirs {
		if strings.HasPrefix(name, disks) {
			return nil, &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeletedOwnerStorageRemains, Path: name}
		}
	}
	for name := range s.files {
		if strings.HasPrefix(name, disks) {
			return nil, &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeletedOwnerStorageRemains, Path: name}
		}
	}
	for name := range s.special {
		if strings.HasPrefix(name, disks) {
			return nil, &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeletedOwnerStorageRemains, Path: name}
		}
	}
	// Decision B: only the version 1 families may lie beside the pair.
	for _, names := range []map[string]bool{s.dirNames(base), s.fileNames(base)} {
		for name := range names {
			if !deletedOwnerFamilies[strings.Split(strings.TrimPrefix(name, base), "/")[0]] {
				return nil, &RecoveryInventoryRefusal{Reason: RecoveryRefusalDeletedOwnerHistory, Path: base + strings.Split(strings.TrimPrefix(name, base), "/")[0]}
			}
		}
	}
	if e = s.consume(p.intent, "intent", owner.OwnerOperationID, nil); e != nil {
		return nil, e
	}
	if e = s.consume(p.receipt, "result", owner.OwnerOperationID, nil); e != nil {
		return nil, e
	}
	s.edge("command_parent", p.intent, s.routePath(head))
	s.edge("command_parent", p.receipt, p.intent)
	return &inventoryDeletedOwner{head: head, receipt: receipt}, nil
}

// dirNames and fileNames list the inventoried directories and files
// strictly under prefix.
func (s *recoveryInventorySnapshot) dirNames(prefix string) map[string]bool {
	out := map[string]bool{}
	for name := range s.dirs {
		if strings.HasPrefix(name, prefix) {
			out[name] = true
		}
	}
	return out
}

func (s *recoveryInventorySnapshot) fileNames(prefix string) map[string]bool {
	out := map[string]bool{}
	for name := range s.files {
		if strings.HasPrefix(name, prefix) {
			out[name] = true
		}
	}
	return out
}
