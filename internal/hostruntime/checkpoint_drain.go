package hostruntime

import (
	"context"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type CheckpointDrainedOperation struct {
	CommandSHA256 string
	ProfileSHA256 string
	StartedAt     time.Time
	ExitedAt      time.Time
}
type CheckpointDrainHistory struct {
	// RecoveredLaunched is an explicitly recovered launched attempt without an accepted resume receipt.
	RecoveredLaunched map[string]OrdinaryResumeRecoveryResult
	// CheckpointResumed records terminal provenance from validated resume receipts.
	CheckpointResumed    map[string]bool
	Unlaunched           map[string]string
	Operations           map[string]CheckpointDrainedOperation
	DiskOwnerOperationID string
	ProfileSHA256        string
}

// VerifyCollectedCheckpointHistory is read-only terminal evidence, never launch
// or artifact-readiness authority. Every collection must be complete and all
// captured, restored and original runtime resources must remain absent.
func VerifyCollectedCheckpointHistory(ctx context.Context, workspace string) (CheckpointDrainHistory, error) {
	var z CheckpointDrainHistory
	if ctx == nil {
		return z, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return z, err
	}
	if err := trusted(workspace, true); err != nil {
		return z, err
	}
	dir := filepath.Join(workspace, "checkpoint-deletions")
	if err := trusted(dir, true); err != nil {
		return z, err
	}
	var result CheckpointCleanupResult
	raw, err := readCheckpointCleanupFile(filepath.Join(dir, "completed.json"))
	if err != nil {
		return z, err
	}
	if decode(raw, &result) != nil || !result.ValidFor(result.Command) {
		return z, ErrRecoveryRequired
	}
	var intent CheckpointCleanupCommand
	raw, err = readCheckpointCleanupFile(filepath.Join(dir, "intent.json"))
	if err != nil || decode(raw, &intent) != nil || intent.SHA256() != result.Command.SHA256() {
		return z, ErrRecoveryRequired
	}
	if err = checkpointCleanupInventory(workspace, "checkpoint-deletions", map[string]bool{"intent.json": true, "completed.json": true}); err != nil {
		return z, err
	}
	store, err := checkpoint.OpenReader(filepath.Join(workspace, "checkpoint-artifacts"))
	if err != nil {
		return z, err
	}
	defer store.Close()
	var first checkpoint.Manifest
	for _, pin := range intent.Checkpoints {
		receipt, done, e := store.ReadCollectionMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
		if e != nil || !done || !receipt.Valid() || !checkpointCollectionIntegrityMatches(intent, pin, receipt) {
			return z, fmt.Errorf("checkpoint collection proof: %w", ErrRecoveryRequired)
		}
		if first.CheckpointID == "" {
			first = receipt.Manifest
		}
	}
	graph, err := readCheckpointProjectionBound(ctx, workspace, intent.ProfileSHA256, first.Resources)
	if err != nil || !checkpointCleanupMatchesProfile(intent, intent.ProfileSHA256, graph) {
		return z, fmt.Errorf("checkpoint inactive lineage: %w", ErrRecoveryRequired)
	}
	if err = checkpointVerifyCollectionCompletions(ctx, workspace, intent.ProfileSHA256, graph); err != nil {
		return z, err
	}
	if intent.ContainedRecovery != nil {
		if e := verifyColdContainedRecoveredTarget(workspace, *intent.ContainedRecovery); e != nil {
			return z, e
		}
	}
	if intent.LaunchRecovery != nil {
		if e := verifyColdLaunchRecoveredTarget(workspace, *intent.LaunchRecovery); e != nil {
			return z, e
		}
	}
	if intent.Disposal != nil {
		if e := verifyColdDisposedTarget(workspace, *intent.Disposal); e != nil {
			return z, e
		}
	}
	if intent.Cold != nil {
		if e := verifyCheckpointColdStopped(ctx, workspace, *intent.Cold); e != nil {
			return z, e
		}
	}
	z = CheckpointDrainHistory{CheckpointResumed: map[string]bool{}, Unlaunched: map[string]string{}, Operations: map[string]CheckpointDrainedOperation{}, DiskOwnerOperationID: intent.DiskOwnerOperationID, ProfileSHA256: intent.ProfileSHA256}
	for _, s := range graph.suspended {
		src := s.Manifest.Source
		var started PersistentStatus
		if resumed, ok := graph.resumed[src.StartOperationID]; ok {
			started = resumed.Status
		} else {
			if err = trusted(filepath.Join(workspace, "persistent"), true); err != nil {
				return z, err
			}
			if err = execRead(filepath.Join(workspace, "persistent", src.StartOperationID+".started.json"), &started); err != nil {
				return z, err
			}
		}
		if !started.ValidObservation() || !started.StartedSuccessfully() || started.OperationID != src.StartOperationID || started.CommandSHA256 != src.StartCommandSHA256 || started.ProfileSHA256 != intent.ProfileSHA256 || s.SourceExit.ExitedAt.Before(started.StartedAt) {
			return z, ErrRecoveryRequired
		}
		z.Operations[src.StartOperationID] = CheckpointDrainedOperation{src.StartCommandSHA256, intent.ProfileSHA256, started.StartedAt, s.SourceExit.ExitedAt}
	}
	for id, r := range graph.resumed {
		z.CheckpointResumed[id] = true
		exit, ok := graph.exited[id]
		if !ok || exit.Runtime != r.Runtime || exit.ExitedAt.Before(r.Status.StartedAt) {
			return z, ErrRecoveryRequired
		}
		z.Operations[id] = CheckpointDrainedOperation{r.Command.SHA256(), intent.ProfileSHA256, r.Status.StartedAt, exit.ExitedAt}
	}
	for id, r := range graph.aborted {
		if err = checkpointUnlaunchedAbsent(workspace, id); err != nil {
			return z, err
		}
		z.Unlaunched[id] = r.Command.Resume.SHA256()
	}

	if err = addCollectedPredecessors(ctx, workspace, graph, result, &z); err != nil {
		return z, err
	}
	for id := range z.Operations {
		if err = persistentDeleteResourcesAbsent(id); err != nil {
			return z, err
		}
		if _, err = os.Lstat(filepath.Join(workspace, "persistent-disks", id)); !os.IsNotExist(err) {
			return z, ErrRecoveryRequired
		}
	}
	// Empty roots are retained; any child, including an unknown replacement,
	// means collection is no longer sufficient evidence for network teardown.
	for _, name := range []string{"checkpoint-captures", "persistent-disks"} {
		if err = checkpointCleanupInventory(workspace, name, map[string]bool{}); err != nil {
			return z, err
		}
	}
	storeNames := map[string]bool{}
	for _, pin := range intent.Checkpoints {
		published, e := store.ReadPublicationMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
		if e != nil {
			return z, e
		}
		if published {
			storeNames[pin.CheckpointID+".provenance.json"] = true
		}
		for _, suffix := range []string{".ownership.json", ".collection-intent.json", ".collected.json"} {
			storeNames[pin.CheckpointID+suffix] = true
		}
	}
	if err = checkpointDrainMetadataInventory(ctx, workspace, "checkpoint-artifacts", storeNames); err != nil {
		return z, err
	}
	if err = checkpointVerifyCleanupPlans(ctx, workspace, graph); err != nil {
		return z, err
	}
	return z, ctx.Err()
}

// Inventory every skipped metadata directory. A valid receipt cannot authorize
// unrelated files, symlinks, pending staging directories or reintroduced payloads.
func checkpointDrainMetadataInventory(ctx context.Context, workspace, name string, allowed map[string]bool) error {
	if len(allowed) > 3072 {
		return ErrRecoveryRequired
	}
	dir := filepath.Join(workspace, name)
	if err := trusted(dir, true); err != nil {
		return err
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(len(allowed) + 1)
	f.Close()
	if (err != nil && err != io.EOF) || len(names) != len(allowed) {
		return ErrRecoveryRequired
	}
	for _, n := range names {
		if !allowed[n] {
			return ErrRecoveryRequired
		}
	}

	for file := range allowed {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := readCheckpointCleanupFile(filepath.Join(workspace, name, file))
		if err != nil || len(raw) == 0 {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// Accounting deliberately retains an interrupted historical collection. Network
// drain is stricter: every retained collection intent must have its matching
// complete receipt and independently verified absence of all owned payloads.
func checkpointVerifyCollectionCompletions(ctx context.Context, workspace, profile string, graph checkpointProjection) error {
	dir := filepath.Join(workspace, "checkpoint-collections")
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return nil
	}
	if err := trusted(dir, true); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 2048 {
		return ErrRecoveryRequired
	}
	allowed := map[string]bool{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".intent.json") {
			continue
		}
		var c CheckpointCollectCommand
		raw, err := readCheckpointCleanupFile(filepath.Join(dir, entry.Name()))
		if err != nil || decode(raw, &c) != nil || !checkpointCollectMatches(c, profile, graph) || entry.Name() != c.Target.Manifest.CheckpointID+".intent.json" {
			return ErrRecoveryRequired
		}
		if _, done, err := readCheckpointCollected(ctx, Profile{Workspace: workspace}, c); err != nil || !done {
			return ErrRecoveryRequired
		}
		allowed[entry.Name()] = true
		allowed[c.Target.Manifest.CheckpointID+".completed.json"] = true
	}
	return checkpointDrainMetadataInventory(ctx, workspace, "checkpoint-collections", allowed)
}
