package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// Private exercise only. Hold fleet.mu then manager.mu and the original
// workspace lock throughout. The key source must serialize rotation with
// publication. Neither a spent slot nor a signed approval proves cleanup.
func (f *PersistentFleet) verifyAndPublishStopLocked(ctx context.Context, m *PersistentManager, currentKey func() string, approval executiongrant.StopVerificationApproval, grant executiongrant.Grant) error {
	if f == nil || m == nil || ctx == nil || ctx.Err() != nil || currentKey == nil {
		return ErrRecoveryRequired
	}
	s, _ := m.session.(*persistentSession)
	if !s.verificationOwner(m) || s.verification == nil {
		return ErrRecoveryRequired
	}
	a := s.verification
	if a.spent || a.route == nil || a.storage == nil {
		return ErrRecoveryRequired
	}
	r, route, storage := a.request, a.route, a.storage
	public := currentKey()
	deadline := a.created.Add(executiongrant.MaxLifetime)
	for _, limit := range []time.Time{grant.Payload.ExpiresAt, approval.ExpiresAt} {
		if limit.Before(deadline) {
			deadline = limit
		}
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	authorized := func() bool {
		now := time.Now()
		return public != "" && ctx.Err() == nil && s.verification == a && a.request == r && a.route == route && a.storage == storage &&
			!grant.Payload.IssuedAt.Before(a.created) && !grant.Payload.IssuedAt.After(now) && !approval.IssuedAt.Before(a.created) &&
			stopVerificationLive(now, a.created, deadline, approval) &&
			executiongrant.VerifyStopFor(public, grant, r.CommandSHA256, r.NodeID, r.NodeGenerationSHA256, r.OperationID, r.StopOperationID, now) == nil &&
			executiongrant.VerifyStopVerification(public, approval, r, now) == nil
	}
	if !authorized() || f.verifyStopStorageLocked(ctx, m, public, approval) != nil {
		return ErrRecoveryRequired
	}
	// All physical barriers, including deferred closes, succeeded in this
	// call. Generic shutdown must never repeat cleanup on an uncertain write.
	a.storageVerified = true
	p := *storage
	p.spent = true
	root, dir, err := m.lifecycleJournal()
	if err != nil {
		return ErrRecoveryRequired
	}
	defer root.Close()
	defer dir.Close()
	st, err := journalStat(dir)
	if err != nil || !inventorySameStat(st, p.journals.start.dir) {
		return ErrRecoveryRequired
	}
	for _, name := range []string{persistentRecoveryFamily, "persistent-lineage"} {
		if _, err := lstatJournalAt(root, name); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
	}
	names, err := listJournalAt(dir, persistentJournalEntries)
	if err != nil || len(names) > persistentJournalEntries-2 {
		return ErrRecoveryRequired
	}
	if m.guestExecPending() || recoveryAdmissionFence(m.p) != nil || checkpointLifecycleFence(m.p.Workspace) != nil || restartNotDeletedAt(root, s.id) != nil ||
		route.recheckLocked() != nil || !s.stopResourcesAbsent(ctx) || currentKey() != public || p.recheckLocked() != nil || !route.namedLocked() || !a.original.matchesLocked(s) || !authorized() {
		return ErrRecoveryRequired
	}
	now := time.Now().UTC()
	terminal := m.active
	terminal.State, terminal.StoppedAt, terminal.Shutdown = "stopped", &now, &a.proof
	terminal.Evidence.CleanupVerified = true
	if !terminal.ValidObservation() || currentKey() != public || !route.namedLocked() || !authorized() {
		return ErrRecoveryRequired
	}
	// Once the first exclusive write starts, finish durability independently
	// of the delivery context. Never adopt an existing intent or terminal.
	expected := make(map[string][]byte, 2)
	published := map[string]unix.Stat_t{s.id + ".intent.json": p.journals.start.records[0], s.id + ".started.json": p.journals.start.records[1]}
	for _, record := range []struct {
		name   string
		status PersistentStatus
	}{
		{s.id + ".stop-intent.json", m.active}, {s.id + ".stopped.json", terminal},
	} {
		raw, err := json.Marshal(record.status)
		if err != nil {
			return ErrRecoveryRequired
		}
		expected[record.name] = raw
		var stamp unix.Stat_t
		if writeExclusivePinnedAt(dir, record.name, record.status, &stamp) != nil {
			return ErrRecoveryRequired
		}
		published[record.name] = stamp
		if !p.publicationCurrentLocked(root, dir, route, published, expected) {
			return ErrRecoveryRequired
		}
	}
	fd := s.jailfd
	s.jailfd = -1
	if unix.Close(fd) != nil {
		return ErrRecoveryRequired
	}
	s.stopped = true
	m.active = terminal
	m.session = nil
	m.unfinishedShutdown = false
	m.releaseLock()
	return nil
}

// The start directory changes on each create. Compare its original inode
// and every expected record, including the files just synced. The shutdown
// directory and both original shutdown records must remain unchanged.
func (p *stopVerificationPin) publicationCurrentLocked(root, dir *os.File, route *stopRoutePin, published map[string]unix.Stat_t, expected map[string][]byte) bool {
	id := p.request.OperationID
	if !p.currentLocked() || !p.attempt.original.matchesLocked(p.session) || !p.recheckLaunchLocked() || p.owner.recheckLocked() != nil || !route.namedLocked() {
		return false
	}
	shutdown, err := openPersistentJournal(root, persistentShutdownFamily)
	if err != nil {
		return false
	}
	defer shutdown.Close()
	shutdownNames := [2]string{id + ".intent.json", id + ".request.json"}
	if !p.journals.shutdown.unchanged(root, persistentShutdownFamily, shutdown, shutdownNames) {
		return false
	}
	before, err := journalStat(dir)
	if err != nil || !journalPrivateDirectory(before) {
		return false
	}
	names, err := listJournalAt(dir, persistentJournalEntries+1)
	if err != nil || len(names) > persistentJournalEntries {
		return false
	}
	for _, name := range names {
		if _, ok := published[name]; !ok && strings.HasPrefix(name, id) {
			return false
		}
	}
	// A write to the same inode before its first stamp would escape
	// metadata comparison. Check exact bytes including the prior intent.
	for name, want := range expected {
		raw, err := readJournalAt(dir, name, true)
		if err != nil || !bytes.Equal(raw, want) {
			return false
		}
	}
	// readJournalAt syncs each file. Barrier the same directory after
	// the last read, then recheck the published names before release.
	if syncJournalDir(dir) != nil {
		return false
	}
	// Lifecycle readback and directory sync may block. Compare the retained
	// identities again without starting another round of journal syncs.
	const family = "persistent-ownership"
	ownership, err := openPersistentJournal(root, family)
	if err != nil {
		return false
	}
	defer ownership.Close()
	if !p.currentLocked() || !p.attempt.original.matchesLocked(p.session) || !p.launchMatchesLocked() ||
		p.owner.recheckLocked() != nil ||
		!p.launch.files.unchanged(root, family, ownership, [2]string{id + ".prepared.json", id + ".launched.json"}) ||
		!p.journals.shutdown.unchanged(root, persistentShutdownFamily, shutdown, shutdownNames) {
		return false
	}
	for name, want := range published {
		st, err := lstatJournalAt(dir, name)
		if err != nil || !inventorySameStat(st, want) {
			return false
		}
	}
	after, err := journalStat(dir)
	return err == nil && inventorySameStat(before, after) && sameJournalEntry(root, persistentJournalName, dir) == nil && route.namedLocked() && p.currentLocked()
}
