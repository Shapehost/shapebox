package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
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
func verifyCheckpointNetworkHistory(ctx context.Context, workspace string, g checkpointProjection) error {
	dir := filepath.Join(workspace, "checkpoint-network")
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		for _, r := range g.resumed {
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
	for id, c := range g.resumes {
		if c.Manifest.Network == nil {
			continue
		}
		result, completed := g.resumed[id]
		var intent checkpointNetworkIntent
		present, e := read(id, ".request.json", &intent)
		if e != nil {
			return e
		}
		if !present {
			if completed {
				return ErrRecoveryRequired
			}
			continue
		}
		if intent.Version != 1 || intent.ManifestSHA256 != c.ManifestSHA256 || !checkpointNetworkRequestValid(c, intent.Stage, intent.Request) {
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
			continue
		}
		if ack.ValidateFor(intent.Request) != nil || ack.Observed.IfIndex != c.Manifest.Network.IfIndex {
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
			continue
		}
		if !checkpointNetworkProofValid(c, active) || active.Stage != intent.Stage || active.Request != intent.Request || active.Acknowledgement != ack {
			return ErrRecoveryRequired
		}
		if completed && (result.Status.Evidence.CheckpointNetwork == nil || *result.Status.Evidence.CheckpointNetwork != active) {
			return ErrRecoveryRequired
		}
	}
	return checkpointDrainMetadataInventory(ctx, workspace, "checkpoint-network", allowed)
}
