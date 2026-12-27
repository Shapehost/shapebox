//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Observation only. A successful lookup cannot renew a grant, create a
// route, adopt an incomplete target or return boot authority.
func (f *PersistentFleet) lookupPreparedDamage(ctx context.Context, cmd CheckpointDamageRecoveryCommand,
	observe func(context.Context, Profile) (checkpoint.Compatibility, error)) error {
	return f.inspectPreparedDamage(ctx, cmd, observe, nil)
}

type preparedDamageHandoff struct {
	trust     func() damageGrantTrust
	request   damageGrantRequest
	preflight func(context.Context, Profile) error
	use       func(context.Context, *damageLaunch) error
}

func (f *PersistentFleet) inspectPreparedDamage(ctx context.Context, cmd CheckpointDamageRecoveryCommand,
	observe func(context.Context, Profile) (checkpoint.Compatibility, error), handoff *preparedDamageHandoff) error {
	if handoff != nil && (handoff.trust == nil || handoff.request == nil || handoff.use == nil) {
		return ErrInvalid
	}
	hash := cmd.SHA256()
	if hash == "" || observe == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	resume := cmd.Candidate.Fence.Command.Resume()
	m, done, call, err := f.checkpointDamageProbeManager(ctx, resume)
	if err != nil {
		return err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	source := resume.Manifest.Source
	if profileHash(m.p) != resume.ProfileSHA256 || (m.session != nil && m.active.OperationID != source.StartOperationID) {
		return ErrRecoveryRequired
	}
	if err = m.checkpointAbortLock(call); err != nil {
		return err
	}
	type snapshot struct {
		fleet, owner, journal, target ObjectIdentity
		record                        damageRecordPin
	}
	var reserved damageRecoveryClaim
	var target Profile
	var exit checkpoint.ExitProof
	var first snapshot
	var witnessPin damageRecordPin
	id := cmd.Candidate.Identity.OperationID
	check := func(call context.Context, stage *damageFleetStage) error {
		if err := call.Err(); err != nil {
			return err
		}
		if f.closed || cmd.SHA256() != hash {
			return ErrRecoveryRequired
		}
		fleet, err := f.pinFleet()
		if err != nil {
			return err
		}
		defer fleet.Close()
		if stage != nil {
			if err = f.rootHistoryAdmission(); err != nil {
				return err
			}
			if names, e := listJournalAt(fleet, 2048); e != nil || len(names) >= 2048 {
				return ErrRecoveryRequired
			}
		}
		routes, err := f.entriesAt(fleet, stage)
		if err != nil {
			return err
		}
		start, ok := routes[source.StartOperationID]
		alias, live := routes[resume.Identity.OperationID]
		if !ok || !live || start.Owner != source.DiskOwnerOperationID || !sameFleetEntry(alias, warmResumeRoute(start, resume)) {
			return ErrRecoveryRequired
		}
		if err = f.refuseRetiredRouteReuse(routes, id); err != nil {
			return err
		}
		held, _, err := f.damageReservationsAt(fleet, routes)
		if err != nil || !held[id] {
			return ErrRecoveryRequired
		}
		ws, err := openPrivateJournalBeneath(fleet, start.Owner)
		if err != nil {
			return err
		}
		defer ws.Close()
		if !sameColdDirectory(int(m.lock.Fd()), int(ws.Fd())) || checkDamageWitness(ws, witnessPin) != nil {
			return ErrRecoveryRequired
		}
		j, err := openCheckpointJournalIn(int(ws.Fd()), m.p.Workspace)
		if err != nil {
			return err
		}
		defer j.Close()
		if !j.exists() {
			return ErrRecoveryRequired
		}
		g, err := readCheckpointDamageProjectionIn(call, j, m.p, resume)
		if err != nil {
			return err
		}
		claim := g.damageClaim
		if claim == nil || claim.Command.SHA256() != hash || len(g.damageFenced) != 1 || g.damageFenced[resume.Identity.OperationID].SHA256() != cmd.Candidate.FenceSHA256 {
			return ErrRecoveryRequired
		}
		latest, err := currentSuspendedCapture(g)
		if err != nil || latest == nil || latest.Manifest.SHA256() != resume.ManifestSHA256 {
			return ErrRecoveryRequired
		}
		suspended, err := checkpointDamageFenceAdmissible(m.p, resume, g)
		if err != nil {
			return err
		}
		if handoff != nil {
			if err = f.damageCapacity(fleet, routes, start, claim.Target, g); err != nil {
				return err
			}
		}
		dest, err := openPrivateJournalBeneath(fleet, id)
		if err != nil {
			return err
		}
		defer dest.Close()
		var now snapshot
		for file, obj := range map[*os.File]*ObjectIdentity{fleet: &now.fleet, ws: &now.owner, j.dir: &now.journal, dest: &now.target} {
			*obj, _, err = ownershipObjectFD(int(file.Fd()))
			if err != nil {
				return err
			}
		}
		_, now.record, err = readDamageRecord(j.dir, resume.Identity.OperationID+damageClaimSuffix)
		if err != nil || now.record.SHA256 != snapshotHash(*claim) || sameJournalEntry(fleet, start.Owner, ws) != nil || sameJournalEntry(ws, checkpointJournalName, j.dir) != nil || sameJournalEntry(fleet, id, dest) != nil {
			return ErrRecoveryRequired
		}
		liveFleet, e := openOwnershipPath(f.dir, unix.O_RDONLY|unix.O_DIRECTORY)
		if e != nil {
			return e
		}
		defer unix.Close(liveFleet)
		if !sameColdDirectory(liveFleet, int(fleet.Fd())) {
			return ErrRecoveryRequired
		}
		if first == (snapshot{}) {
			first = now
			reserved = *claim
			target = f.ownerProfile(claim.Target)
			exit = suspended.SourceExit
		} else if first != now || suspended.SourceExit != exit {
			return ErrRecoveryRequired
		}
		return call.Err()
	}
	if err = f.withDamageFleetLock(func() error { return check(call, nil) }); err != nil {
		return err
	}
	current, err := observe(call, m.p)
	if err != nil {
		return err
	}
	if handoff != nil {
		return withPinnedPreparedDamageTarget(call, target, cmd, current, first.record, func(attempt *damageLaunch, pinned func(*damageSpawnCheck) error, publish func(time.Time, time.Time) error) error {
			root := attempt.root
			if handoff.preflight != nil {
				if err := handoff.preflight(call, target); err != nil {
					return err
				}
			}
			stageFor := func(verify func() error) *damageFleetStage { return &damageFleetStage{id, root, verify} }
			validate := func(ctx context.Context, spawn *damageSpawnCheck) error {
				var stage *damageFleetStage
				if spawn != nil {
					stage = stageFor(func() error { return pinned(spawn) })
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := recoveryAdmissionFence(m.p); err != nil {
					return err
				}
				if err := recoveryAdmissionFence(target); err != nil {
					return err
				}
				live, err := observe(ctx, m.p)
				if err != nil {
					return err
				}
				if !ColdCompatibilityMatches(resume.Manifest.Compatibility, live) {
					return ErrRecoveryRequired
				}
				if err = f.withDamageFleetLock(func() error { return check(ctx, stage) }); err != nil {
					return err
				}
				store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
				if err != nil {
					return err
				}
				defer store.Close()
				if err = store.VerifyDamageSourceExit(checkpoint.ReadOnlyContext(ctx), resume.Manifest, cmd.Candidate.Fence.Diagnosis, exit); err != nil {
					return err
				}
				if err = pinned(spawn); err != nil {
					return err
				}
				return ctx.Err()
			}
			if err := validate(call, nil); err != nil {
				return err
			}
			wait, cancel := context.WithTimeout(call, executiongrant.CheckpointMaxLifetime)
			defer cancel()
			grant, err := handoff.request(wait, id, hash)
			if err != nil {
				return err
			}
			if err = wait.Err(); err != nil {
				return err
			}
			verify := func() error {
				trust := handoff.trust()
				if cmd.SHA256() != hash {
					return ErrRecoveryRequired
				}
				return cmd.VerifyGrant(trust.public, trust.node, trust.generation, grant, time.Now().UTC())
			}
			if err = verify(); err != nil {
				return err
			}
			action, stop := context.WithDeadline(call, grant.Payload.ExpiresAt)
			defer stop()
			authorized := func(request context.Context) error {
				if err := request.Err(); err != nil {
					return err
				}
				spawn, _ := request.Value(damageSpawnKey{}).(*damageSpawnCheck)
				if err := validate(action, spawn); err != nil {
					return err
				}
				if err := verify(); err != nil {
					return err
				}
				return action.Err()
			}
			if err = authorized(action); err != nil {
				return err
			}
			// Serialize the final capacity and route slot check with the
			// exclusive publication. Do not retain the fleet lock for use.
			err = f.withDamageFleetLock(func() error {
				if err := check(action, nil); err != nil {
					return err
				}
				if err := f.rootHistoryAdmission(); err != nil {
					return err
				}
				fleet, err := f.pinFleet()
				if err != nil {
					return err
				}
				defer fleet.Close()
				obj, _, err := ownershipObjectFD(int(fleet.Fd()))
				if err != nil || obj != first.fleet || sameJournalEntry(fleet, id, root) != nil {
					return ErrRecoveryRequired
				}
				names, err := listJournalAt(fleet, 2048)
				if err != nil || len(names) >= 2048 {
					return ErrRecoveryRequired
				}
				if err = pinned(nil); err != nil {
					return err
				}
				if err = verify(); err != nil {
					return err
				}
				if err = action.Err(); err != nil {
					return err
				}
				return publish(grant.Payload.IssuedAt, grant.Payload.ExpiresAt)
			})
			if err != nil {
				return err
			}
			if err = authorized(action); err != nil {
				return err
			}
			attempt.claim = reserved
			attempt.check = authorized
			attempt.verify = verify
			// The observed completion time has already been checked. A late
			// cancellation cannot revoke that event or interrupt its recording.
			attempt.witness = func(bound damageRecordPin, result string, verifyTarget func() error) error {
				return f.withDamageFleetLock(func() error {
					// Bound store lock waits independently of the already stamped grant.
					ctx, cancel := context.WithTimeout(context.WithoutCancel(call), executiongrant.CheckpointMaxLifetime)
					defer cancel()
					stage := stageFor(verifyTarget)
					recheck := func() error {
						if !damageLockHeld(m.lock) || !damageLockHeld(attempt.lock) || recoveryAdmissionFence(m.p) != nil || recoveryAdmissionFence(target) != nil {
							return ErrRecoveryRequired
						}
						if err := check(ctx, stage); err != nil {
							return err
						}
						return verifyTarget()
					}
					if witnessPin.valid() || !bound.valid() || !digestPattern.MatchString(result) {
						return ErrRecoveryRequired
					}
					if err := recheck(); err != nil {
						return err
					}
					record := damageSourceWitness{Version: 1, Fleet: first.fleet, Source: first.owner, Journal: first.journal, Target: first.target, Claim: first.record, Binding: bound, CommandSHA256: hash, ResultSHA256: result}
					pin, err := writeDamagePin(m.lock, damageWitnessName, record)
					if err != nil {
						return err
					}
					witnessPin = pin
					if err = recheck(); err != nil {
						return err
					}
					if err = checkDamageWitness(m.lock, pin); err != nil {
						return err
					}
					attempt.confirmed = pin
					return nil
				})
			}
			if err = handoff.use(action, attempt); err != nil {
				return err
			}
			// CKP-18 decides the deadline before the durable receipt.
			if attempt.completed {
				return nil
			}
			return action.Err()
		})
	}
	if err = verifyPreparedDamageTarget(call, target, cmd, current, first.record); err != nil {
		return err
	}
	return f.withDamageFleetLock(func() error { return check(call, nil) })
}
