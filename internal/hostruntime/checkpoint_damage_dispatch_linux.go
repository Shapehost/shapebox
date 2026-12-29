//go:build linux

package hostruntime

import (
	"context"
	"os"
	"strings"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

type damageDisposition uint8

const (
	damagePrepare damageDisposition = iota + 1
	damageInspectClaim
	damageObserveHeld
)

// Decide only which verifier can proceed. Neither a reservation nor
// absence of a process handle is authority to launch. Release the fleet
// lock before acquiring an owner lock or asking for either grant.
func (f *PersistentFleet) damageDisposition(ctx context.Context, cmd CheckpointDamageRecoveryCommand) (damageDisposition, error) {
	var disposition damageDisposition
	id := cmd.Candidate.Identity.OperationID
	owner := cmd.Candidate.Fence.Command.Resume().Manifest.Source.DiskOwnerOperationID
	err := f.withDamageFleetLock(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f.closed {
			return ErrRecoveryRequired
		}
		if a := f.damageAttempts[id]; a != nil {
			if a.source != owner {
				return ErrRecoveryRequired
			}
			disposition = damageObserveHeld
			return nil
		}
		for _, a := range f.damageAttempts {
			if a != nil && a.source == owner {
				return ErrRecoveryRequired
			}
		}
		fleet, err := f.pinFleet()
		if err != nil {
			return err
		}
		defer fleet.Close()
		entries, err := f.entriesAt(fleet)
		if err != nil {
			return err
		}
		claim, err := f.damageReservationAt(fleet, owner, entries)
		if err != nil {
			return err
		}
		if claim != nil {
			held, _, err := f.damageReservationsAt(fleet, entries)
			if err != nil || !held[id] || claim.Command.SHA256() != cmd.SHA256() {
				return ErrRecoveryRequired
			}
			disposition = damageInspectClaim
			return nil
		}
		if _, err = f.planDamageSuccessor(fleet, entries, cmd); err != nil {
			return err
		}
		if _, err = lstatJournalAt(fleet, id); !os.IsNotExist(err) {
			return ErrRecoveryRequired
		}
		disposition = damagePrepare
		return nil
	})
	return disposition, err
}

// RecoverDamage is the synchronous root-helper entry point. The helper
// checks the complete nonce before returning each grant. Independently
// enforce the signed phase here and reverify locally under the owner lock.
func (f *PersistentFleet) RecoverDamage(ctx context.Context, cmd CheckpointDamageRecoveryCommand,
	snapshot func() (string, string, string),
	prepare, boot func(context.Context, string, string) (executiongrant.Grant, error)) (CheckpointDamageRecoveryResult, error) {
	var zero CheckpointDamageRecoveryResult
	if !cmd.Valid() {
		return zero, ErrInvalid
	}
	action, err := f.damageDisposition(ctx, cmd)
	if err != nil {
		return zero, err
	}
	if action == damageObserveHeld {
		return f.lookupHeldDamage(ctx, cmd)
	}
	if !cmd.FitsDamageJournal() || snapshot == nil || prepare == nil || boot == nil {
		return zero, ErrInvalid
	}
	trust := func() damageGrantTrust {
		key, node, generation := snapshot()
		return damageGrantTrust{key, node, generation}
	}
	if action == damagePrepare {
		if err = f.claimDamageSuccessor(ctx, cmd, CurrentCheckpointCompatibility, trust, damagePhaseRequest("prepare", prepare), nil); err != nil {
			return zero, err
		}
	} else if action != damageInspectClaim {
		return zero, ErrRecoveryRequired
	}
	// bootPreparedDamage rechecks the full sealed workspace and launch
	// markers. A failed inspection never falls back to preparation.
	return f.bootPreparedDamage(ctx, cmd, trust, damagePhaseRequest("boot", boot))
}

func damagePhaseRequest(phase string, request damageGrantRequest) damageGrantRequest {
	return func(ctx context.Context, op, digest string) (executiongrant.Grant, error) {
		g, err := request(ctx, op, digest)
		if err != nil {
			return executiongrant.Grant{}, err
		}
		if !executiongrant.ValidDamageChallenge(g.Payload.DamageChallenge) || !strings.HasPrefix(g.Payload.DamageChallenge, phase+":") {
			return executiongrant.Grant{}, executiongrant.ErrInvalid
		}
		return g, nil
	}
}
