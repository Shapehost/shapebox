//go:build linux

package hostruntime

import (
	"context"
	"os"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// transitionLaunchSourceFence verifies the exact protected source history and
// independently observes that neither the source nor any retired attempt can
// execute. It never rewrites historical identities or releases retained disks.
func transitionLaunchSourceFence(ctx context.Context, p Profile, c TransitionResumeCommand, claimed bool) error {
	if !c.Valid() || p.UID == 0 || c.ProfileSHA256 != profileHash(p) {
		return ErrInvalid
	}
	j, err := openCheckpointJournal(p.Workspace)
	if err != nil {
		return err
	}
	defer j.Close()
	return transitionLaunchSourceFenceIn(ctx, j, p, c, claimed)
}

// transitionLaunchSourceFenceIn is transitionLaunchSourceFence below the
// journal j its caller holds (SEC-90 slice 3): both projections and the
// resume fence are read below the descriptor the launch then writes below.
func transitionLaunchSourceFenceIn(ctx context.Context, j *checkpointJournal, p Profile, c TransitionResumeCommand, claimed bool) error {
	if !c.Valid() || p.UID == 0 || c.ProfileSHA256 != profileHash(p) {
		return ErrInvalid
	}
	g, err := readCheckpointAccountingProjectionJ(ctx, j, p)
	if err != nil {
		return err
	}
	owner, ok := g.owners[c.Manifest.Source.SuspendOperationID]
	typed, typedPresent := g.transitionOwners[c.Manifest.Source.SuspendOperationID]
	if claimed {
		if !typedPresent || typed.Phase != "transition_claimed" || typed.Resume != c.ResumeIdentity() || typed.Transition != c.Proof {
			return ErrRecoveryRequired
		}
		owner, ok = typed.PriorOwnership, true
	} else if typedPresent {
		return ErrRecoveryRequired
	}
	suspended, found := g.suspended[c.Manifest.Source.SuspendOperationID]
	// CKP-10 S2: a damage-fenced capture is never transitioned.
	if g.checkpointDamageFenced(c.Manifest.Source.SuspendOperationID) {
		return ErrRecoveryRequired
	}
	if !ok || !found || checkpoint.OwnershipSHA256(owner) != checkpoint.OwnershipSHA256(c.PriorOwnership) || suspended.Manifest.SHA256() != c.ManifestSHA256 || owner.SourceExit == nil || *owner.SourceExit != suspended.SourceExit {
		return ErrRecoveryRequired
	}
	if err = transitionSourceResourcesAbsent(ctx, p, c); err != nil {
		return err
	}
	if err = checkpointResumeFenceIn(j, c.Identity.OperationID); err != nil {
		return err
	}
	again, err := readCheckpointAccountingProjectionJ(ctx, j, p)
	if err != nil {
		return err
	}
	if again.checkpointDamageFenced(c.Manifest.Source.SuspendOperationID) {
		return ErrRecoveryRequired
	}
	if claimed {
		if again.transitionOwners[c.Manifest.Source.SuspendOperationID].SHA256() != typed.SHA256() {
			return ErrRecoveryRequired
		}
	} else if checkpoint.OwnershipSHA256(again.owners[c.Manifest.Source.SuspendOperationID]) != checkpoint.OwnershipSHA256(owner) {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}

func transitionSourceResourcesAbsent(ctx context.Context, p Profile, c TransitionResumeCommand) error {
	var err error
	if c.PriorOwnership.SourceExit == nil {
		return ErrRecoveryRequired
	}
	if _, err = ownershipProcess(c.PriorOwnership.SourceExit.Runtime.PID); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	ids := map[string]bool{c.Manifest.Source.StartOperationID: true}
	for _, retired := range c.PriorOwnership.RetiredAttempts {
		ids[retired.Resume.OperationID] = true
	}
	if c.PriorOwnership.Resume != nil {
		ids[c.PriorOwnership.Resume.OperationID] = true
	}
	for id := range ids {
		if err = persistentDeleteResourcesAbsent(id); err != nil {
			return err
		}
		if c.Manifest.Source.NetworkMode != "isolated_no_nic" {
			if p.networkWorkspace == "" {
				return ErrRecoveryRequired
			}
			network, networkErr := NewPersistentNetwork(p.networkWorkspace, id, "ac-persistent-"+id)
			if networkErr != nil {
				return networkErr
			}
			if err = network.VerifyGone(ctx); err != nil {
				return err
			}
		}
	}
	// The owned UID inventory also fences descendants that escaped a retained
	// process journal. This intentionally refuses another live use of that UID.
	if _, err = transitionOwnedProcessesAbsent(ctx, "/proc", p.UID); err != nil {
		return err
	}
	return ctx.Err()
}
