package hostruntime

import (
	"os"
	"strings"
)

// routeIdentityAt runs under f.mu, before a writer treats an absent ID as
// available. Keep reservations out of the route map: a matching start must
// never adopt an interrupted recovery. Alias writers only need the error.
func (f *PersistentFleet) routeIdentityAt(fleet *os.File, entries map[string]fleetEntry, id string) (uint32, error) {
	if fleet == nil {
		var err error
		fleet, err = f.pinFleet()
		if err != nil {
			return 0, err
		}
		defer fleet.Close()
	}
	held, next, err := f.damageReservationsAt(fleet, entries)
	if err != nil {
		return 0, err
	}
	if held[id] {
		return 0, ErrProfileConflict
	}
	return next, nil
}

func (f *PersistentFleet) damageReservationsAt(fleet *os.File, entries map[string]fleetEntry) (map[string]bool, uint32, error) {
	held := map[string]bool{}
	ids := map[string]bool{}
	uids := map[uint32]bool{}
	next := f.limits.UIDBase
	add := func(v fleetEntry) {
		ids[v.OperationID] = true
		uids[v.RuntimeUID] = true
		if v.RuntimeUID >= next {
			next = v.RuntimeUID + 1
		}
	}
	for _, v := range entries {
		add(v)
	}
	for _, owner := range fleetOwners(entries) {
		claim, err := f.damageReservationAt(fleet, owner, entries)
		if err != nil {
			return nil, 0, err
		}
		if claim == nil {
			continue
		}
		v := claim.Target
		if ids[v.OperationID] || uids[v.RuntimeUID] {
			return nil, 0, ErrRecoveryRequired
		}
		held[v.OperationID] = true
		add(v)
	}
	return held, next, nil
}

// Only read claim and fence records. A capture with unreadable metadata
// still reserves its target. A route can precede its workspace.
func (f *PersistentFleet) damageReservationAt(fleet *os.File, owner string, entries map[string]fleetEntry) (*damageRecoveryClaim, error) {
	ws, err := openJournalBeneath(fleet, owner)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer ws.Close()
	if checkFleetPin(ws) != nil {
		return nil, ErrRecoveryRequired
	}
	j, err := openCheckpointJournalIn(int(ws.Fd()), ws.Name())
	if err != nil {
		return nil, err
	}
	defer j.Close()
	claim, err := f.damageReservationIn(j, owner, entries)
	if err != nil {
		return nil, err
	}
	if sameJournalEntry(fleet, owner, ws) != nil {
		return nil, ErrRecoveryRequired
	}
	return claim, nil
}

// Select a reservation from an already pinned journal before reading
// the capture. An unrelated read error must never trigger tolerance.
func (f *PersistentFleet) damageReservationIn(j *checkpointJournal, owner string, entries map[string]fleetEntry) (*damageRecoveryClaim, error) {
	if j.root == nil {
		return nil, nil
	}
	names, err := j.names(8192)
	if err != nil || len(names) > 8192 {
		return nil, ErrRecoveryRequired
	}
	var name string
	fences := 0
	for _, n := range names {
		if strings.HasSuffix(n, checkpointDamageFenceSuffix) {
			fences++
		}
		if strings.HasSuffix(n, damageClaimSuffix) {
			if name != "" {
				return nil, ErrRecoveryRequired
			}
			name = n
		}
	}
	if j.exists() && sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
		return nil, ErrRecoveryRequired
	}
	if name == "" {
		if _, err := lstatJournalAt(j.root, damageWitnessName); !os.IsNotExist(err) {
			return nil, ErrRecoveryRequired
		}
		return nil, nil
	}
	raw, err := j.read(name, true)
	var c damageRecoveryClaim
	if err != nil || fences != 1 || decode(raw, &c) != nil || !c.valid() || !f.validRouteRecord(c.Target, c.Target.OperationID) {
		return nil, ErrRecoveryRequired
	}
	resume := c.Command.Candidate.Fence.Command.Resume()
	source := resume.Manifest.Source
	start, ok := entries[source.StartOperationID]
	if !ok || start.Owner != owner || source.DiskOwnerOperationID != owner || start.CommandSHA256 != source.StartCommandSHA256 ||
		profileHash(f.ownerProfile(start)) != resume.ProfileSHA256 || name != resume.Identity.OperationID+damageClaimSuffix {
		return nil, ErrRecoveryRequired
	}
	raw, err = j.read(resume.Identity.OperationID+checkpointDamageFenceSuffix, true)
	var fence CheckpointDamageFenceResult
	if err != nil || decode(raw, &fence) != nil || fence.SHA256() != c.Command.Candidate.FenceSHA256 ||
		sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
		return nil, ErrRecoveryRequired
	}
	return &c, nil
}

// A directory without a live route can be a held recovery workspace.
// Recognize only the private preparation families. This is never proof
// of completed preparation or authority to adopt a partial workspace.
func heldDamageWorkspace(fleet *os.File, id string) bool {
	ws, err := openPrivateJournalBeneath(fleet, id)
	if err != nil {
		return false
	}
	defer ws.Close()
	names, err := listJournalAt(ws, 3)
	if err != nil || len(names) > 2 {
		return false
	}
	journal, disks := false, false
	for _, name := range names {
		switch name {
		case damageAllocationJournal:
			journal = true
		case "persistent-disks":
			disks = true
		default:
			return false
		}
		child, err := openPrivateJournalBeneath(ws, name)
		if err != nil {
			return false
		}
		child.Close()
	}
	return (!disks || journal) && sameJournalEntry(fleet, id, ws) == nil
}
