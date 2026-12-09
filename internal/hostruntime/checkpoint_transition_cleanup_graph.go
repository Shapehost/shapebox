package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"sort"
)

// transitionCleanupMatches proves the whole protected lineage, independently of
// the intentionally conservative accounting active bit for v3 ownership.
func transitionCleanupMatches(c TransitionCleanupCommand, profile string, g checkpointProjection) bool {
	if !c.Valid() || c.ProfileSHA256 != profile || !g.present || len(g.suspends) != len(g.suspended) || len(c.Checkpoints) != len(g.suspended) || len(c.Transitions) != len(g.transitionOwners) || len(g.resumes) != len(g.resumed)+len(g.resumeRetired) || len(g.resumeRetirements) != len(g.resumeRetired) || len(g.resumeDisposed)+len(g.transitionPredecessorDisposed) != len(g.resumeRetired) || len(g.aborts)+len(g.coldClaims)+len(g.coldDisposals)+len(g.coldLaunchRecoveries)+len(g.coldContainedRecoveries) != 0 {
		return false
	}
	pins := map[string]string{}
	for _, p := range c.Checkpoints {
		pins[p.CheckpointID] = p.ManifestSHA256
	}
	edges := map[string]TransitionCleanupEdge{}
	for _, e := range c.Transitions {
		edges[e.Resume.Manifest.Source.SuspendOperationID] = e
	}
	type historical struct {
		id string
		o  checkpoint.Ownership
	}
	var histories []historical
	var latest int64
	current, hash, generation := "", "", ""
	for id, s := range g.suspended {
		source := s.Manifest.Source
		if pins[s.Manifest.CheckpointID] != s.Manifest.SHA256() || source.MachineID != c.MachineID || source.NodeID != c.NodeID || source.DiskOwnerOperationID != c.DiskOwnerOperationID || source.ProfileSHA256 != profile {
			return false
		}
		if source.Generation > latest {
			latest = source.Generation
			current = source.StartOperationID
			hash = source.StartCommandSHA256
			generation = source.NodeGenerationSHA256
		}
		if o, typed := g.transitionOwners[id]; typed {
			edge, ok := edges[id]
			if !ok || edge.Resume.SHA256() != g.transitionResumes[o.Resume.OperationID].SHA256() {
				return false
			}
			expected := edge.Ownership
			if o.Phase == "transition_retired" && expected.Phase != "transition_retired" {
				expected.Phase = "transition_retired"
				expected.Revision++
				expected.PriorDisposals = o.PriorDisposals
				expected.TransitionDisposal = o.TransitionDisposal
			}
			if o.SHA256() != expected.SHA256() {
				return false
			}
			if o.Phase == "transition_retired" {
				refs, complete := checkpointOwnerDisposalRefs(g, o.PriorOwnership)
				if !complete || !sameDisposalReferences(refs, o.PriorDisposals) {
					return false
				}
			}

			if o.AmbiguousRetirement != nil {
				terminal, ok := g.transitionAmbiguousResults[o.Resume.OperationID]
				disposed, done := g.transitionAmbiguousDisposed[o.Resume.OperationID]
				if !ok || !done || edge.Ambiguous == nil || edge.AmbiguousDisposal == nil || terminal.SHA256() != edge.Ambiguous.SHA256() || disposed.SHA256() != edge.AmbiguousDisposal.SHA256() {
					return false
				}
				if o.Phase == "transition_retired" {
					ref := disposed.StoreDisposal()
					if o.TransitionDisposal == nil || *o.TransitionDisposal != ref {
						return false
					}
				}
			} else if o.UnlaunchedRetirement != nil {
				terminal, ok := g.transitionTerminated[o.Resume.OperationID]
				disposed, done := g.transitionDisposed[o.Resume.OperationID]
				if !ok || !done || edge.Terminal == nil || edge.Disposal == nil || terminal.SHA256() != edge.Terminal.SHA256() || disposed.SHA256() != edge.Disposal.SHA256() || disposed.Command.Retirement.SHA256() != terminal.SHA256() {
					return false
				}
				if o.Phase == "transition_retired" {
					expected := disposed.StoreDisposal()
					if o.TransitionDisposal == nil || *o.TransitionDisposal != expected {
						return false
					}
				}
			} else {
				proof, ok := g.exited[o.Resume.OperationID]
				if !ok || o.ResumeExit == nil || proof != *o.ResumeExit {
					return false
				}
				if edge.Terminal != nil {
					r, ok := g.transitionTerminated[o.Resume.OperationID]
					if !ok || r.SHA256() != edge.Terminal.SHA256() {
						return false
					}
				}
			}
			histories = append(histories, historical{s.Manifest.CheckpointID, o.PriorOwnership})
		} else {
			o, ok := g.owners[id]
			if !ok || o.SourceExit == nil || *o.SourceExit != s.SourceExit || (o.Resume != nil && o.ResumeExit == nil) {
				return false
			}
			histories = append(histories, historical{s.Manifest.CheckpointID, o})
		}
	}
	for _, r := range g.resumed {
		if r.Command.Identity.MachineGeneration > latest {
			latest = r.Command.Identity.MachineGeneration
			current = r.Command.Identity.OperationID
			hash = r.Command.SHA256()
			generation = r.Command.Identity.NodeGenerationSHA256
		}
	}
	for id, r := range g.transitionResumed {
		o := g.transitionOwners[r.Command.Manifest.Source.SuspendOperationID]
		if o.Resume.OperationID != id || o.ResumeExit == nil || o.ResumeExit.Runtime != r.Runtime {
			return false
		}
		if r.Command.Identity.MachineGeneration > latest {
			latest = r.Command.Identity.MachineGeneration
			current = id
			hash = r.Command.SHA256()
			generation = r.Command.Identity.NodeGenerationSHA256
		}
	}
	unacknowledged := 0
	for id, r := range g.transitionTerminated {
		if r.Command.Unacknowledged != nil {
			if _, ok := g.transitionResumed[id]; ok {
				return false
			}
			if !r.ValidFor(r.Command) || r.Exit == nil {
				return false
			}
			unacknowledged++
		}
	}
	if len(g.transitionResumes) != len(g.transitionResumed)+len(g.transitionDisposed)+len(g.transitionAmbiguousDisposed)+unacknowledged {
		return false
	}
	// A never-launched attempt changes current node authority without becoming
	// the successful source runtime whose original disks are being deleted.
	for _, attempt := range g.transitionResumes {
		if attempt.Identity.MachineGeneration > latest {
			latest = attempt.Identity.MachineGeneration
			generation = attempt.Identity.NodeGenerationSHA256
		}
	}
	if current != c.StartOperationID || hash != c.StartCommandSHA256 || generation != c.NodeGenerationSHA256 {
		return false
	}
	sort.Slice(histories, func(i, j int) bool { return histories[i].id < histories[j].id })
	var refs []checkpoint.ResumeRetirementDisposalReference
	for _, item := range histories {
		r, complete := checkpointOwnerDisposalRefs(g, item.o)
		if !complete {
			return false
		}
		refs = append(refs, r...)
	}
	return sameDisposalReferences(refs, c.ResumeDisposals)
}
