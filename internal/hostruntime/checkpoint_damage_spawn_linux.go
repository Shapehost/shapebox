//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
)

type damageSpawnKey struct{}
type damageSpawnCheck struct {
	committed             bool
	ownershipDir          ObjectIdentity
	prepared, containment damageRecordPin
	files                 *damageStage
	owner                 PersistentOwnership
	lifetime              context.Context
}

// Only a guarded, contained boot uses this path. Its workspace belongs
// to one recovery attempt. Ordinary transition settlement must never
// drain it, even if a record disappears during authorization.
func (s *persistentSession) guardDamageSpawn(c PersistentContainment, files *damageStage, guard func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		if files == nil || !files.ownedBy(s.ownership) || !s.unspawned || s.unspawnedRecord == nil || !s.unspawnedRecord.validFor(s.ownership) || s.ownership.OperationID != s.id || s.ownership.ProfileSHA256 != profileHash(s.p) {
			return ErrRecoveryRequired
		}
		work, dir, err := ownershipDir(s.p.Workspace, false)
		if err != nil {
			return err
		}
		defer work.Close()
		dir.Close()
		current := func() error {
			live, child, err := ownershipDir(s.p.Workspace, false)
			if err != nil {
				return err
			}
			defer live.Close()
			defer child.Close()
			if !sameColdDirectory(int(work.Fd()), int(live.Fd())) || !files.ownedBy(s.ownership) {
				return ErrRecoveryRequired
			}
			return files.current(ctx)
		}
		proof := &damageSpawnCheck{files: files, owner: s.ownership}
		return checkDamageSpawnOwnership(work, *s.unspawnedRecord, s.ownership, c, func() error {
			if err := files.check(ctx); err != nil {
				return err
			}
			scope, cancel := context.WithCancel(ctx)
			defer cancel()
			proof.lifetime = scope
			return guard(context.WithValue(scope, damageSpawnKey{}, proof))
		}, func(dir *os.File, pins [3]damageRecordPin) error {
			obj, _, e := ownershipObjectFD(int(dir.Fd()))
			if e != nil {
				return e
			}
			proof.ownershipDir = obj
			proof.prepared, proof.containment = pins[1], pins[2]
			if err := current(); err != nil {
				return err
			}
			if err := commitDamageSpawn(work, dir, s.id, pins[0]); err != nil {
				return err
			}
			// The common release step now has nothing left to consume.
			s.unspawned = false
			if err := current(); err != nil {
				return err
			}
			proof.committed = true
			return nil
		})
	}
}

// Compare with the session's own records, never a reconstructed launch.
// Replacing even identical bytes while the guard waits loses the pin.
func checkDamageSpawnOwnership(root *os.File, u persistentUnspawned, p PersistentOwnership, c PersistentContainment, guard func() error, commit func(*os.File, [3]damageRecordPin) error) error {
	if guard == nil || commit == nil || !u.validFor(p) || !c.ValidFor(p) {
		return ErrRecoveryRequired
	}
	const name = "persistent-ownership"
	dir, err := openPrivateJournalBeneath(root, name)
	if err != nil {
		return err
	}
	defer dir.Close()
	records := [...]struct {
		suffix string
		value  any
	}{{unspawnedSuffix, u}, {".prepared.json", p}, {".containment.json", c}}
	var pins [len(records)]damageRecordPin
	check := func(first bool) error {
		st, e := journalStat(dir)
		if e != nil || !journalPrivateDirectory(st) || sameJournalEntry(root, name, dir) != nil {
			return ErrRecoveryRequired
		}
		for i, r := range records {
			key := p.OperationID + r.suffix
			var canonical json.RawMessage
			if e := ownershipRead(dir, key, &canonical); e != nil {
				return e
			}
			expected, e := json.Marshal(r.value)
			if e != nil || !bytes.Equal(canonical, expected) {
				return ErrRecoveryRequired
			}
			raw, pin, e := readDamageRecord(dir, key)
			if e != nil || !pin.valid() || !bytes.Equal(raw, expected) || (!first && pins[i] != pin) {
				return ErrRecoveryRequired
			}
			pins[i] = pin
		}
		names, e := listJournalAt(dir, len(records)+1)
		if e != nil || len(names) != len(records) || sameJournalEntry(root, name, dir) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	if err = check(true); err != nil {
		return err
	}
	if err = guard(); err != nil {
		return err
	}
	if err = check(false); err != nil {
		return err
	}
	return commit(dir, pins)
}

// Consume only this attempt's transient unspawned marker, under the
// workspace lock. A lost commit leaves launch.json and containment held.
// Never resume this attempt by treating a missing marker as success.
func commitDamageSpawn(root, dir *os.File, id string, pin damageRecordPin) error {
	if !operationPattern.MatchString(id) || !pin.valid() {
		return ErrRecoveryRequired
	}
	key := id + unspawnedSuffix
	const label = "unspawned:damage-spawn"
	if err := durableNamespace("unlink", label, func() error {
		if sameJournalEntry(root, "persistent-ownership", dir) != nil {
			return ErrRecoveryRequired
		}
		if _, live, err := readDamageRecord(dir, key); err != nil || live != pin {
			return ErrRecoveryRequired
		}
		return unlinkJournalAt(dir, key)
	}); err != nil {
		return err
	}
	if err := durableSyncDirFile(dir, label); err != nil {
		return err
	}
	if sameJournalEntry(root, "persistent-ownership", dir) != nil {
		return ErrRecoveryRequired
	}
	return ownershipRecordAbsent(dir, key)
}
