package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"os"
	"path/filepath"
)

type checkpointNetworkIntent struct {
	Version        int                                `json:"version"`
	ManifestSHA256 string                             `json:"manifest_sha256"`
	Stage          PersistentNetworkStage             `json:"stage"`
	Request        guestprotocol.NetworkRebindRequest `json:"request"`
}

// Partial records remain valid retained uncertainty, never successful resume or
// cleanup evidence. Completed resumes require every exact durable phase.
//
// The journal belongs to an ordinary resume (g.resumes) or, since CKP-107, to
// a transition resume (g.transitionResumes): a restricted-network transition
// launch journals its request before its spawn guard re-reads this projection.
// Before CKP-107 that request was an unknown record here, so every such guard,
// and every later reader, refused (M5 W5‴ I.5).
func verifyCheckpointNetworkHistory(ctx context.Context, workspace string, g checkpointProjection) error {
	dir := filepath.Join(workspace, "checkpoint-network")
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		for _, r := range g.resumed {
			if r.Command.Manifest.Network != nil {
				return ErrRecoveryRequired
			}
		}
		for _, r := range g.transitionResumed {
			if r.Command.Manifest.Network != nil {
				return ErrRecoveryRequired
			}
		}
		return nil
	} else if e != nil {
		return e
	}
	if e := trusted(dir, true); e != nil {
		return e
	}
	allowed := map[string]bool{}
	read := func(id, suffix string, out any) (bool, error) {
		if e := ctx.Err(); e != nil {
			return false, e
		}
		name := id + suffix
		raw, e := readJournalMode(filepath.Join(dir, name), true)
		if os.IsNotExist(e) {
			return false, nil
		}
		if e != nil {
			return false, e
		}
		if decode(raw, out) != nil {
			return false, ErrRecoveryRequired
		}
		allowed[name] = true
		return true, nil
	}
	// journal checks one resume's records in writer order. proof is the
	// completed result's evidence, nil while the resume is incomplete.
	journal := func(id, manifestSHA string, ifIndex int, completed bool, proof *CheckpointNetworkEvidence, requestValid func(PersistentNetworkStage, guestprotocol.NetworkRebindRequest) bool, proofValid func(CheckpointNetworkEvidence) bool) error {
		var intent checkpointNetworkIntent
		present, e := read(id, ".request.json", &intent)
		if e != nil {
			return e
		}
		if !present {
			if completed {
				return ErrRecoveryRequired
			}
			return nil
		}
		if intent.Version != 1 || intent.ManifestSHA256 != manifestSHA || !requestValid(intent.Stage, intent.Request) {
			return ErrRecoveryRequired
		}
		var ack guestprotocol.NetworkRebindResult
		present, e = read(id, ".ack.json", &ack)
		if e != nil {
			return e
		}
		if !present {
			if completed {
				return ErrRecoveryRequired
			}
			return nil
		}
		if ack.ValidateFor(intent.Request) != nil || ack.Observed.IfIndex != ifIndex {
			return ErrRecoveryRequired
		}
		var active CheckpointNetworkEvidence
		present, e = read(id, ".active.json", &active)
		if e != nil {
			return e
		}
		if !present {
			if completed {
				return ErrRecoveryRequired
			}
			return nil
		}
		if !proofValid(active) || active.Stage != intent.Stage || active.Request != intent.Request || active.Acknowledgement != ack {
			return ErrRecoveryRequired
		}
		if completed && (proof == nil || *proof != active) {
			return ErrRecoveryRequired
		}
		return nil
	}
	for id, c := range g.resumes {
		if c.Manifest.Network == nil {
			continue
		}
		result, completed := g.resumed[id]
		if e := journal(id, c.ManifestSHA256, c.Manifest.Network.IfIndex, completed, result.Status.Evidence.CheckpointNetwork,
			func(s PersistentNetworkStage, q guestprotocol.NetworkRebindRequest) bool {
				return checkpointNetworkRequestValid(c, s, q)
			},
			func(p CheckpointNetworkEvidence) bool { return checkpointNetworkProofValid(c, p) }); e != nil {
			return e
		}
	}
	for id, c := range g.transitionResumes {
		if c.Manifest.Network == nil {
			continue
		}
		result, completed := g.transitionResumed[id]
		if e := journal(id, c.ManifestSHA256, c.Manifest.Network.IfIndex, completed, result.Status.Evidence.CheckpointNetwork,
			func(s PersistentNetworkStage, q guestprotocol.NetworkRebindRequest) bool {
				return transitionNetworkRequestValid(c, s, q)
			},
			func(p CheckpointNetworkEvidence) bool { return transitionNetworkProofValid(c, p) }); e != nil {
			return e
		}
	}
	return checkpointDrainMetadataInventory(ctx, workspace, "checkpoint-network", allowed)
}
