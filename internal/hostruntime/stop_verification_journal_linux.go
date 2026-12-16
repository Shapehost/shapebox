package hostruntime

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Private, read-only preflight for an ordinary persistent start. The caller
// holds m.mu and the workspace lock. A pin is meaningful only in the session
// that observed exit. It cannot authorize or reconstruct a retry.
type stopJournalPin struct {
	attempt         *stopVerificationAttempt
	root            unix.Stat_t
	start, shutdown stopJournalPair
}

type stopJournalPair struct {
	dir     unix.Stat_t
	records [2]unix.Stat_t
}

func (a *stopVerificationAttempt) pinJournalsLocked() (*stopJournalPin, error) {
	if a == nil || !a.session.verificationOwner(a.manager) || a.session.verification != a || a.lock != a.manager.lock {
		return nil, ErrRecoveryRequired
	}
	m := a.manager
	binding, err := stopVerificationBinding(m.active, a.proof)
	if err != nil || binding != a.binding || a.proof.Outcome != "guest_shutdown_observed" ||
		!a.proof.validFor(m.active) || a.proof.StopOperationID != a.request.StopOperationID ||
		a.proof.RequestSHA256 != a.request.ShutdownRequestSHA256 || !operationPattern.MatchString(a.session.id) {
		return nil, ErrRecoveryRequired
	}
	root, err := pinPersistentWorkspace(a.lock, m.p.Workspace)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer root.Close()
	p := &stopJournalPin{attempt: a}
	p.root, err = journalStat(root)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	start, err := openPersistentJournal(root, persistentJournalName)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer start.Close()
	shutdown, err := openPersistentJournal(root, persistentShutdownFamily)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer shutdown.Close()

	id := a.session.id
	intent := m.active
	intent.State, intent.GuestBootID, intent.Evidence = "starting", "", Evidence{}
	startNames := [2]string{id + ".intent.json", id + ".started.json"}
	shutdownNames := [2]string{id + ".intent.json", id + ".request.json"}
	if !p.start.read(start, persistentJournalEntries, id, startNames, [2]any{intent, m.active}) ||
		!p.shutdown.read(shutdown, persistentShutdownEntries, id, shutdownNames, [2]any{
			shutdownRecord{Version: 1, Phase: "intent", Evidence: shutdownIntentEvidence(a.proof)},
			shutdownRecord{Version: 1, Phase: "request", Evidence: shutdownRequestEvidence(a.proof)},
		}) || !p.start.unchanged(root, persistentJournalName, start, startNames) ||
		!p.shutdown.unchanged(root, persistentShutdownFamily, shutdown, shutdownNames) {
		return nil, ErrRecoveryRequired
	}
	last, err := journalStat(root)
	if err != nil || !inventorySameStat(last, p.root) {
		return nil, ErrRecoveryRequired
	}
	return p, nil
}

// Other starts may share these journals. For this start the two expected
// names exhaust each family, excluding even partial terminals or fallback.
// Match the exact bytes emitted by writeExclusiveAt, including field names.
func (p *stopJournalPair) read(dir *os.File, limit int, id string, names [2]string, want [2]any) bool {
	var err error
	p.dir, err = journalStat(dir)
	if err != nil || !journalPrivateDirectory(p.dir) {
		return false
	}
	entries, err := listJournalAt(dir, limit+1)
	if err != nil || len(entries) > limit {
		return false
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry, id) && entry != names[0] && entry != names[1] {
			return false
		}
	}
	for i, name := range names {
		st, err := lstatJournalAt(dir, name)
		if err != nil || !journalRecordStat(st) || st.Nlink != 1 || st.Mode&07777 != 0600 {
			return false
		}
		p.records[i] = st
		expected, err := json.Marshal(want[i])
		if err != nil {
			return false
		}
		raw, err := readJournalAt(dir, name, true)
		if err != nil || !bytes.Equal(raw, expected) {
			return false
		}
	}
	// Both record contents and their directory entries must be durable.
	return syncJournalDir(dir) == nil
}

func (p stopJournalPair) unchanged(root *os.File, family string, dir *os.File, names [2]string) bool {
	for i, name := range names {
		st, err := lstatJournalAt(dir, name)
		if err != nil || !inventorySameStat(st, p.records[i]) {
			return false
		}
	}
	st, err := lstatJournalAt(root, family)
	return err == nil && inventorySameStat(st, p.dir)
}

// Re-read from the same owner lock and reject even byte-identical replacements.
func (p *stopJournalPin) recheckLocked() error {
	if p == nil {
		return ErrRecoveryRequired
	}
	next, err := p.attempt.pinJournalsLocked()
	if err != nil || !inventorySameStat(p.root, next.root) {
		return ErrRecoveryRequired
	}
	for _, pair := range [][2]stopJournalPair{{p.start, next.start}, {p.shutdown, next.shutdown}} {
		if !inventorySameStat(pair[0].dir, pair[1].dir) {
			return ErrRecoveryRequired
		}
		for i, st := range pair[0].records {
			if !inventorySameStat(st, pair[1].records[i]) {
				return ErrRecoveryRequired
			}
		}
	}
	return nil
}
