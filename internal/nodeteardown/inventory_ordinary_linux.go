package nodeteardown

import (
	"context"
	"os"
	"slices"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/inventorycodec"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Private, offline review only. The caller supplies independent custody
// inputs. No plan, action or inventory request leaves the locked review.
func previewOrdinaryInventory(ctx context.Context, in Input, signed inventoryExport, review inventoryReview, local inventoryObservation, generation hostruntime.HostGeneration, receipt string) (pairedInventoryReview, error) {
	return previewOrdinaryInventoryIn(ctx, ProductionEnvironment(), in, signed, review, local, generation, receipt)
}

func previewOrdinaryInventoryIn(ctx context.Context, env Environment, in Input, signed inventoryExport, review inventoryReview, local inventoryObservation, generation hostruntime.HostGeneration, receipt string) (pairedInventoryReview, error) {
	var result pairedInventoryReview
	if os.Geteuid() != 0 || review.observe == nil || review.witness == nil || !checkpointLive(ctx) ||
		review.revalidation != nil && review.revalidation.bound != nil {
		return result, errInventoryPreview
	}
	_, err := buildForReview(ctx, env, in, nil, func(p *planner, host Host, revalidate func() bool) error {
		var err error
		result, err = p.reviewOrdinaryInventoryLocked(signed, review, local, host, generation, receipt, revalidate)
		return err
	})
	if err != nil || !checkpointLive(ctx) || result.preview.Version != 2 || !hexDigest.MatchString(result.checkpointSHA256) {
		return pairedInventoryReview{}, errInventoryPreview
	}
	return result, nil
}

// An ordinary workspace needs no paired inventory exception. Never
// manufacture or remove a planner refusal to obtain a root descriptor.
func ordinaryWorkspacePath(data, workspace string, blockers []Unattributed, mounts []string) ([]string, bool) {
	if len(blockers) != 0 {
		return nil, false
	}
	return inventoryWorkspacePath(data, workspace, mounts)
}

// Offline, read-only comparison. Supply the generation and receipt from
// independent custody, never the export. Project and machine claims from
// local evidence remain provisional until verifyOrdinary matches the full
// terminal set to the independent witnessed assignments on all three walks.
func (p *planner) reviewOrdinaryInventoryLocked(signed inventoryExport, review inventoryReview, local inventoryObservation, host Host, generation hostruntime.HostGeneration, receipt string, revalidate func() bool) (pairedInventoryReview, error) {
	var zero pairedInventoryReview
	if revalidate == nil || !hexDigest.MatchString(receipt) || len(local.Owners) == 0 || len(local.Owners) > 1024 ||
		!generation.ValidQualificationGeneration() || generation.SHA256() != local.AcceptedGenerationSHA256 {
		return zero, errInventoryPreview
	}
	scope := inventoryPreview{Version: 2, GenerationWorkspaceRole: hostruntime.RecoveryQualificationLane, NodeID: local.NodeID, OldGeneration: generation}
	for _, e := range local.Owners {
		scope.Owners = append(scope.Owners, e.Owner)
	}
	slices.SortFunc(scope.Owners, func(a, b hostruntime.RecoveryOwnerClaim) int {
		return strings.Compare(a.OwnerOperationID, b.OwnerOperationID)
	})
	var pin *pairedRootPin
	defer func() {
		if pin != nil {
			pin.close()
		}
	}()
	var original []hostruntime.TeardownTerminal
	var request pairedRequestPin
	var graphDigest, workspacePath string
	verified, err := review.verifyOrdinary(p.ctx, signed, local, func(ctx context.Context, keys inventoryWalkKeys) (ordinaryObservation, error) {
		var empty ordinaryObservation
		if p.env.Root != "/" || p.env.RootUID != 0 || p.env.heldData == nil || p.env.Drain == nil || p.env.InventoryRequest != nil ||
			p.shape != ShapeComplete || host.MachineIDHash != local.MachineIDHash || host.Hostname != local.Hostname ||
			p.ip.Digest != local.InstallPlanSHA256 || !pairedDecisionMatches(p.cp, local) || p.workload != WorkloadTeardownCompleted ||
			p.ip.SmokeProfile == nil || p.ip.RuntimeTrust == nil || p.ip.Config.Runtime == nil {
			return empty, errInventoryPreview
		}
		raw := p.profileBytes(serviceinstall.TeardownConfigRoot+"/smoke-profile.json", *p.ip.SmokeProfile)
		profile, err := inventorycodec.DecodeTeardownProfile(raw, maxConfigFile)
		if err != nil {
			return empty, errInventoryPreview
		}
		current, err := p.pinInventoryRoot(host, profile.Workspace, ordinaryWorkspacePath)
		if err != nil {
			return empty, errInventoryPreview
		}
		if pin == nil {
			pin = current
			workspacePath = profile.Workspace
		} else {
			defer current.close()
			if current.mount != pin.mount || current.descriptor.SHA256() != pin.descriptor.SHA256() {
				return empty, errInventoryPreview
			}
		}
		if !p.pairedServicesStopped() || p.env.Drain(ctx, profile) != nil {
			return empty, errInventoryPreview
		}
		trust, ok := p.rootRecord(serviceinstall.TeardownConfigRoot+"/runtime-trust.json", maxConfigFile, 0600)
		if !ok || sum(trust) != p.ip.RuntimeTrust.SHA256 || !keys.trustedBy(trust, local.NodeID) {
			return empty, errInventoryPreview
		}
		fd, err := unix.FcntlInt(uintptr(pin.children[len(pin.children)-1]), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return empty, errInventoryPreview
		}
		workspace := os.NewFile(uintptr(fd), profile.Workspace)
		defer workspace.Close()
		digest, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, workspace, profile, local.NodeID, keys.ExecutionPublicKey, keys.QualificationChallengeID, receipt)
		if err != nil || digest != local.AcceptedGenerationSHA256 || hostruntime.VerifyNoPairedHistoryAt(ctx, workspace) != nil {
			return empty, errInventoryPreview
		}
		terminals, err := inventoryTerminals(ctx, workspace)
		if err != nil || !pairedTerminalsMatch(local.NodeID, digest, local.Owners, terminals) {
			return empty, errInventoryPreview
		}
		if original == nil {
			original = slices.Clone(terminals)
		} else if !slices.Equal(original, terminals) {
			return empty, errInventoryPreview
		}
		q, ok := request.compose(scope, pin.descriptor, profile, p.ip.Config.Runtime.Capacity)
		if !ok || q.OldGeneration.SHA256() != digest {
			return empty, errInventoryPreview
		}
		graph, err := hostruntime.InspectTeardownPreviewLocked(ctx, q, p.env.heldData)
		if err != nil || !pairedOwnerResultsMatch(local.Owners, graph) {
			return empty, errInventoryPreview
		}
		snapshots, exports, aborts := hostruntime.RebootNodeHeldBindings(graph)
		if len(snapshots) != 0 || len(exports) != 0 || len(aborts) != 0 || len(hostruntime.RebootRestoreBindings(graph)) != 0 {
			return empty, errInventoryPreview
		}
		hash := graph.SHA256()
		if hash == "" || graphDigest != "" && hash != graphDigest {
			return empty, errInventoryPreview
		}
		graphDigest = hash
		after, err := p.pinInventoryRoot(host, profile.Workspace, ordinaryWorkspacePath)
		if err != nil {
			return empty, errInventoryPreview
		}
		defer after.close()
		if after.mount != pin.mount || after.descriptor.SHA256() != pin.descriptor.SHA256() ||
			!ordinaryHistoryMatches(ctx, workspace, original) {
			return empty, errInventoryPreview
		}
		return ordinaryObservation{NoPairedHistory: true, QualificationReceiptSHA256: receipt, GenerationSHA256: digest, Terminals: terminals}, nil
	}, revalidate)
	if err != nil || !checkpointLive(p.ctx) || request.walks != 3 || !hexDigest.MatchString(request.digest) || !hexDigest.MatchString(graphDigest) {
		return zero, errInventoryPreview
	}
	// The last checkpoint read can block after the third walk. The
	// workspace directory can stay pinned while a nested receipt changes
	// or a paired journal appears. Recheck both through the original pin.
	if pin == nil || len(pin.children) == 0 {
		return zero, errInventoryPreview
	}
	final, err := p.pinInventoryRoot(host, workspacePath, ordinaryWorkspacePath)
	if err != nil {
		return zero, errInventoryPreview
	}
	defer final.close()
	if final.mount != pin.mount || final.descriptor.SHA256() != pin.descriptor.SHA256() || !checkpointLive(p.ctx) {
		return zero, errInventoryPreview
	}
	fd, err := unix.FcntlInt(uintptr(pin.children[len(pin.children)-1]), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return zero, errInventoryPreview
	}
	workspace := os.NewFile(uintptr(fd), workspacePath)
	defer workspace.Close()
	if !ordinaryHistoryMatches(p.ctx, workspace, original) {
		return zero, errInventoryPreview
	}
	return pairedInventoryReview{verifiedInventory: verified, inventoryPlanBinding: inventoryPlanBinding{requestSHA256: request.digest, graphSHA256: graphDigest}}, nil
}

// Re-enumerate to catch a newly added owner as well as a changed
// record in the original set.
func ordinaryHistoryMatches(ctx context.Context, workspace *os.File, original []hostruntime.TeardownTerminal) bool {
	if len(original) == 0 || !checkpointLive(ctx) || hostruntime.VerifyNoPairedHistoryAt(ctx, workspace) != nil {
		return false
	}
	current, err := inventoryTerminals(ctx, workspace)
	return err == nil && slices.Equal(current, original) && checkpointLive(ctx)
}
