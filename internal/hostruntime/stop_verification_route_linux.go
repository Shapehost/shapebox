package hostruntime

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

// Private comparison for a first ordinary start. Hold fleet.mu then
// manager.mu from the initial pin through the last recheck. Never build a missing manager,
// acquire a replacement lease, or infer ownership from a route alone.
type stopRoutePin struct {
	fleet                                        *PersistentFleet
	attempt                                      *stopVerificationAttempt
	rootLock, fleetLock, identityLock, ownerLock *os.File
	root, directory, owner, route, identity      unix.Stat_t
}

func (f *PersistentFleet) pinStopRouteLocked(a *stopVerificationAttempt) (*stopRoutePin, error) {
	if f == nil || f.ctx == nil || f.ctx.Err() != nil || f.closed || !f.limits.Valid() ||
		f.runtimeLock == nil || f.lock == nil || f.identityLock == nil || f.identityLock.Fd() == ^uintptr(0) ||
		f.dir != filepath.Join(f.p.Workspace, "fleet") || a == nil || !a.request.Valid() ||
		!a.session.verificationOwner(a.manager) || a.session.verification != a || a.lock != a.manager.lock {
		return nil, ErrRecoveryRequired
	}
	id, m := a.request.OperationID, a.manager
	if f.managers[id] != m || a.session.id != id || f.checkpointActivities[id] != nil ||
		m.active.CommandSHA256 != a.request.CommandSHA256 || m.p.networkWorkspace != f.p.Workspace ||
		a.session.p.networkWorkspace != f.p.Workspace {
		return nil, ErrRecoveryRequired
	}
	pin := &stopRoutePin{fleet: f, attempt: a, rootLock: f.runtimeLock, fleetLock: f.lock, identityLock: f.identityLock, ownerLock: m.lock}
	var err error
	if pin.identity, err = journalStat(pin.identityLock); err != nil {
		return nil, ErrRecoveryRequired
	}
	if pin.root, err = journalStat(pin.rootLock); err != nil {
		return nil, ErrRecoveryRequired
	}
	if pin.directory, err = journalStat(pin.fleetLock); err != nil || pin.directory.Mode&07777 != 0700 {
		return nil, ErrRecoveryRequired
	}
	if pin.owner, err = journalStat(pin.ownerLock); err != nil || pin.owner.Mode&07777 != 0700 {
		return nil, ErrRecoveryRequired
	}
	name := id + ".json"
	if pin.route, err = lstatJournalAt(pin.fleetLock, name); err != nil || !journalRecordStat(pin.route) ||
		pin.route.Nlink != 1 || pin.route.Mode&07777 != 0600 || !pin.namedLocked() {
		return nil, ErrRecoveryRequired
	}

	// Use the ordinary durable fleet scan, including the shared UID checks.
	entries, err := f.entriesAt(pin.fleetLock)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	v, ok := entries[id]
	if !ok || v.Owner != id || v.RestoreManifestSHA256 != "" || v.CommandSHA256 != a.request.CommandSHA256 ||
		v.NetworkMode != m.active.NetworkMode || v.RuntimeUID != m.active.Evidence.RuntimeUID ||
		!sameRuntimeProfile(v.RuntimeProfile, m.active.RuntimeProfile) ||
		profileHash(f.ownerProfile(v)) != m.active.ProfileSHA256 ||
		profileHash(m.p) != m.active.ProfileSHA256 || profileHash(a.session.p) != m.active.ProfileSHA256 {
		return nil, ErrRecoveryRequired
	}
	for op, entry := range entries {
		if entry.Owner == id && op != id {
			return nil, ErrRecoveryRequired
		}
	}
	expected, err := json.Marshal(v)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	// Retired aliases still count against an original, unaliased owner.
	if retiredRoutesAbsent(m.p.Workspace) != nil {
		return nil, ErrRecoveryRequired
	}
	raw, err := readJournalAt(pin.fleetLock, name, true)
	if err != nil || !bytes.Equal(raw, expected) || syncJournalDir(pin.fleetLock) != nil || !pin.namedLocked() {
		return nil, ErrRecoveryRequired
	}
	return pin, nil
}

func (p *stopRoutePin) currentLocked() bool {
	f, a := p.fleet, p.attempt
	id := a.request.OperationID
	if p.rootLock.Fd() == ^uintptr(0) || p.fleetLock.Fd() == ^uintptr(0) || f.closed || f.ctx.Err() != nil || f.runtimeLock != p.rootLock || f.lock != p.fleetLock ||
		f.identityLock != p.identityLock || p.identityLock.Fd() == ^uintptr(0) || a.lock != p.ownerLock ||
		a.manager.lock != p.ownerLock || f.managers[id] != a.manager || f.checkpointActivities[id] != nil ||
		!a.session.verificationOwner(a.manager) || a.session.verification != a {
		return false
	}
	// An open descriptor and matching path survive unlock or downgrade.
	// Inspect the original descriptions without attempting reacquisition.
	identity, err := journalStat(p.identityLock)
	return err == nil && inventorySameStat(p.identity, identity) &&
		fsidentity.ExclusiveFlockHeld(int(p.identityLock.Fd()), p.identity.Ino) &&
		fsidentity.ExclusiveFlockHeld(int(p.rootLock.Fd()), p.root.Ino) &&
		fsidentity.ExclusiveFlockHeld(int(p.fleetLock.Fd()), p.directory.Ino) &&
		fsidentity.ExclusiveFlockHeld(int(p.ownerLock.Fd()), p.owner.Ino)
}

func (p *stopRoutePin) namedLocked() bool {
	if !p.currentLocked() {
		return false
	}
	id := p.attempt.request.OperationID
	root, err := pinPublicationRoot(p.fleet.p.Workspace)
	if err != nil {
		return false
	}
	defer root.Close()
	st, err := journalStat(root)
	if err != nil || !journalTrustedDirectory(st) || !inventorySameStat(p.root, st) {
		return false
	}
	dir, err := openFleetBelow(root, "fleet")
	if err != nil {
		return false
	}
	defer dir.Close()
	st, err = journalStat(dir)
	if err != nil || !inventorySameStat(p.directory, st) {
		return false
	}
	st, err = lstatJournalAt(dir, id)
	if err != nil || !inventorySameStat(p.owner, st) || retiredRoutesAbsent(p.attempt.manager.p.Workspace) != nil {
		return false
	}
	st, err = lstatJournalAt(dir, id+".json")
	return err == nil && inventorySameStat(p.route, st) && p.currentLocked()
}

func (p *stopRoutePin) recheckLocked() error {
	if p == nil || !p.namedLocked() {
		return ErrRecoveryRequired
	}
	next, err := p.fleet.pinStopRouteLocked(p.attempt)
	if err != nil || !inventorySameStat(p.root, next.root) || !inventorySameStat(p.directory, next.directory) ||
		!inventorySameStat(p.owner, next.owner) || !inventorySameStat(p.route, next.route) {
		return ErrRecoveryRequired
	}
	return nil
}
