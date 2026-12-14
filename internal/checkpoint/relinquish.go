package checkpoint

import "context"

// Relinquishment binds the irreversible local ownership change to one
// planned move. The executor must authenticate the command and establish
// runtime absence under its workspace lock. Digests alone prove neither.
type Relinquishment struct {
	CheckpointID          string `json:"checkpoint_id"`
	ManifestSHA256        string `json:"manifest_sha256"`
	DurableManifestSHA256 string `json:"durable_manifest_sha256"`
	OperationID           string `json:"operation_id"`
	CommandSHA256         string `json:"command_sha256"`
	NodeGenerationSHA256  string `json:"node_generation_sha256"`
	PriorOwnershipSHA256  string `json:"prior_ownership_sha256"`
	RuntimeAbsenceSHA256  string `json:"runtime_absence_sha256"`
}

// Versions 1 and 2 have existing claim semantics. Version 3 is already
// used by transition ownership. No prior version can encode this phase.
func (o Ownership) validRelinquished(m Manifest) bool {
	r := o.Relinquishment
	if r == nil || o.Version != 4 || o.Phase != "relinquished" || o.Revision != 2 || o.Resume != nil || o.Runtime != nil || o.ResumeExit != nil || len(o.RetiredAttempts) != 0 {
		return false
	}
	prior := o
	prior.Version, prior.Revision, prior.Phase, prior.Relinquishment = 1, 1, "source_exited", nil
	return prior.valid(m) && r.CheckpointID == m.CheckpointID && r.ManifestSHA256 == m.SHA256() &&
		r.NodeGenerationSHA256 == m.Source.NodeGenerationSHA256 && r.PriorOwnershipSHA256 == OwnershipSHA256(prior) &&
		ownerID.MatchString(r.OperationID) && r.OperationID != m.Source.StartOperationID && r.OperationID != m.Source.DiskOwnerOperationID && r.OperationID != m.Source.SuspendOperationID &&
		ownerDigest.MatchString(r.CommandSHA256) && ownerDigest.MatchString(r.RuntimeAbsenceSHA256) && ownerDigest.MatchString(r.DurableManifestSHA256) && r.DurableManifestSHA256 != r.ManifestSHA256
}

// Relinquish writes a one-way source phase. It grants no import authority.
// A repeat of the same operation returns the original record only after
// another durability barrier. A failed write never returns a receipt.
func (s *Store) Relinquish(ctx context.Context, r Relinquishment) (Ownership, error) {
	var out Ownership
	err := s.withOwned(ctx, func(root int) error {
		if err := requireNoCollection(root, r.CheckpointID); err != nil {
			return err
		}
		m, err := verifyLocked(ctx, root, r.CheckpointID, r.ManifestSHA256)
		if err != nil {
			return err
		}
		o, ok, err := readOwnership(root, m)
		if err != nil {
			return err
		}
		if !ok {
			return ErrRecoveryRequired
		}
		if o.Relinquishment != nil {
			if *o.Relinquishment != r {
				return ErrConflict
			}
			if err = replayBarrier(root); err != nil {
				return err
			}
			out = o
			return nil
		}
		if o.Version != 1 || o.Phase != "source_exited" || o.Resume != nil || o.Revision != 1 || OwnershipSHA256(o) != r.PriorOwnershipSHA256 {
			return ErrConflict
		}
		o.Version, o.Revision, o.Phase, o.Relinquishment = 4, 2, "relinquished", &r
		if !o.valid(m) {
			return ErrInvalid
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = writeOwnership(root, m, o); err != nil {
			return err
		}
		out = o
		return nil
	})
	if err != nil {
		return Ownership{}, err
	}
	return out, nil
}
