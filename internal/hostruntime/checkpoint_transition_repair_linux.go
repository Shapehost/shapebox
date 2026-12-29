//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"time"
)

// verifyTransitionRepairAuthorityIn reads the records, the projection and
// the source fence below the journal descriptor j holds (SEC-90 slice 3).
func verifyTransitionRepairAuthorityIn(ctx context.Context, j *checkpointJournal, p Profile, c TransitionTerminalCommand, publicKey string) error {
	if !c.Valid() || c.RepairAuthorization == nil {
		return ErrInvalid
	}
	a := *c.RepairAuthorization
	if !a.Valid(publicKey) || time.Now().UTC().Before(a.Grant.Payload.ExpiresAt) {
		return ErrRecoveryRequired
	}
	raw, err := j.read(c.Resume.Identity.OperationID+".transition-execution.json", true)
	var recorded TransitionExecutionAuthorization
	missing := os.IsNotExist(err)
	if !(missing && c.NoDelivery) && (err != nil || decode(raw, &recorded) != nil || snapshotHash(recorded) != snapshotHash(a)) {
		return ErrRecoveryRequired
	}
	if c.NoDelivery && !missing {
		fence, fenceErr := j.read(c.Resume.Identity.OperationID+".transition-terminal-intent.json", true)
		var terminal TransitionTerminalCommand
		if fenceErr != nil || decode(fence, &terminal) != nil || terminal.SHA256() != c.SHA256() {
			return ErrRecoveryRequired
		}
	}
	g, err := readCheckpointAccountingProjectionJ(ctx, j, p)
	if err != nil {
		return err
	}
	owner, claimed := g.transitionOwners[c.Resume.Manifest.Source.SuspendOperationID]
	if missing {
		for _, directory := range []string{"persistent-disks", "checkpoint-transition-quarantine"} {
			if _, err := os.Lstat(filepath.Join(p.Workspace, directory, c.Resume.Identity.OperationID)); !os.IsNotExist(err) {
				return ErrRecoveryRequired
			}
		}
		id := c.Resume.Identity.OperationID
		if claimed || g.transitionResumes[id].SHA256() != "" || g.transitionResumed[id].SHA256() != "" {
			return ErrRecoveryRequired
		}
	}
	if claimed && owner.SHA256() != c.ExpectedOwnership.SHA256() {
		result, found := g.transitionTerminated[c.Resume.Identity.OperationID]
		if !found || !result.ValidFor(c) || owner.UnlaunchedRetirement == nil || *owner.UnlaunchedRetirement != result.StoreRetirement() {
			return ErrRecoveryRequired
		}
		if err = transitionSourceResourcesAbsent(ctx, p, c.Resume); err != nil {
			return err
		}
	} else if err = transitionLaunchSourceFenceIn(ctx, j, p, c.Resume, claimed); err != nil {
		return err
	}
	// CKP-108: an unspawned launch's preparation is accepted here; the
	// never-launched execution settles it before it publishes the claim.
	return transitionNeverLeftovers(ctx, p, c.Resume, nil)
}

// A fresh terminal grant already verified by the helper is required before this
// function. The caller has durably written the exact terminal intent first.
func (f *PersistentFleet) publishTransitionTerminalClaim(ctx context.Context, s *checkpointTransitionNeverSession, c TransitionTerminalCommand, hook func(string) error) error {
	if err := verifyTransitionRepairAuthorityIn(ctx, s.journal, s.manager.p, c, s.publicKey); err != nil {
		return err
	}
	raw, err := s.journal.read(c.Resume.Identity.OperationID+".transition-terminal-intent.json", true)
	var intent TransitionTerminalCommand
	if err != nil || decode(raw, &intent) != nil || intent.SHA256() != c.SHA256() {
		return ErrRecoveryRequired
	}
	if c.NoDelivery {
		// Persist only the exact expired control-plane issuance, after the
		// terminal fence. This never records a launch or an exit proof.
		if err = retirementWriteExactAt(s.root, s.journal.fd(), c.Resume.Identity.OperationID+".transition-execution.json", *c.RepairAuthorization); err != nil {
			return err
		}
		if hook != nil {
			if err = hook("repair_authority_recorded"); err != nil {
				return err
			}
		}
	}
	f.mu.Lock()
	entries, err := f.entries()
	if err == nil {
		_, err = f.routeIdentityAt(nil, entries, c.Resume.Identity.OperationID)
	}
	source, exists := entries[c.Resume.Manifest.Source.StartOperationID]
	if err == nil && (!exists || source.Owner != c.Resume.Manifest.Source.DiskOwnerOperationID || source.CommandSHA256 != c.Resume.Manifest.Source.StartCommandSHA256) {
		err = ErrRecoveryRequired
	}
	target := source
	target.OperationID = c.Resume.Identity.OperationID
	target.CommandSHA256 = c.Resume.SHA256()
	target.RestoreManifestSHA256 = ""
	if err == nil {
		if old, exists := entries[target.OperationID]; exists {
			if !sameFleetEntry(old, target) {
				err = ErrProfileConflict
			}
		} else if err = f.refuseRetiredRouteReuse(entries, target.OperationID); err == nil {
			// W6: a retired repair route is never routed again. A repair
			// is not a new launch, so the root history budget does not
			// apply (docs/fleet-route-retention.md §7).
			err = f.writeRoute(target.OperationID, target)
		}
	}
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if hook != nil {
		if err = hook("repair_route_published"); err != nil {
			return err
		}
	}
	if err = verifyTransitionRepairAuthorityIn(ctx, s.journal, s.manager.p, c, s.publicKey); err != nil {
		return err
	}
	owner, found, err := s.store.LookupTransitionOwnership(ctx, c.Resume.Manifest.CheckpointID, c.Resume.ManifestSHA256)
	if err != nil {
		return err
	}
	if !found {
		owner, _, err = s.store.ClaimTransitionResume(ctx, c.Resume.Manifest.CheckpointID, c.Resume.ManifestSHA256, c.Resume.Proof, c.Resume.ResumeIdentity(), c.Resume.CurrentCompatibility)
		if err != nil {
			return err
		}
	}
	if owner.ClaimSHA256() != c.ExpectedOwnership.ClaimSHA256() {
		return ErrRecoveryRequired
	}
	if hook != nil {
		if err = hook("repair_claim_published"); err != nil {
			return err
		}
	}
	if err = retirementWriteExactAt(s.root, s.journal.fd(), c.Resume.Identity.OperationID+".transition-resume-intent.json", c.Resume); err != nil {
		return err
	}
	if hook != nil {
		if err = hook("repair_intent_published"); err != nil {
			return err
		}
	}
	return verifyTransitionRepairAuthorityIn(ctx, s.journal, s.manager.p, c, s.publicKey)
}
