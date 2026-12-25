package nodeteardown

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/inventorycodec"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

func (p *planner) pairedServicesStopped() bool {
	if p.env.Units == nil {
		return false
	}
	for _, name := range []string{serviceinstall.HelperUnitName, serviceinstall.NodeUnitName} {
		s, err := p.env.Units(p.ctx, name)
		if err != nil || !pairedUnitStopped(s, name) {
			return false
		}
	}
	return true
}

// Enumerate independently of the signed export for both paired and
// ordinary reviews. Fleet routes have a .json suffix. Only owners have
// bare operation names, validated again by the terminal and graph readers.
func inventoryTerminals(ctx context.Context, workspace *os.File) ([]hostruntime.TeardownTerminal, error) {
	before, names, err := inventoryFleetSnapshot(workspace)
	if err != nil {
		return nil, errInventoryPreview
	}
	ids := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !inventoryID.MatchString(n) })
	terminals, err := hostruntime.ObserveTeardownTerminalsAt(ctx, workspace, ids)
	if err != nil || !inventoryFleetUnchanged(workspace, before, names) || !checkpointLive(ctx) {
		return nil, errInventoryPreview
	}
	return terminals, nil
}

// The terminal reader starts its own observation after enumeration. Reopen
// the named directory and compare entries as well as identity across that
// boundary, including on filesystems with coarse timestamps.
func inventoryFleetUnchanged(workspace *os.File, before unix.Stat_t, names []string) bool {
	after, current, err := inventoryFleetSnapshot(workspace)
	return err == nil && sameInventoryFleet(before, after) && slices.Equal(names, current)
}

func sameInventoryFleet(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Ctim == b.Ctim && a.Mtim == b.Mtim
}

func inventoryFleetSnapshot(workspace *os.File) (unix.Stat_t, []string, error) {
	var before, after unix.Stat_t
	fd, err := unix.Openat2(int(workspace.Fd()), "fleet", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return before, nil, errInventoryPreview
	}
	defer unix.Close(fd)
	if unix.Fstat(fd, &before) != nil {
		return before, nil, errInventoryPreview
	}
	names, err := dirNames(fd, 2048)
	if err != nil || unix.Fstatat(int(workspace.Fd()), "fleet", &after, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameInventoryFleet(before, after) {
		return before, nil, errInventoryPreview
	}
	return before, names, nil
}

// Rebuilding the blocked plan cannot detect every terminal change. Compare
// all owner and receipt fields again through the pinned workspace after
// the last authority challenge and local service probes. Re-enumerate the
// fleet so a newly present owner cannot hide behind unchanged receipts.
func (pin *pairedRootPin) terminalsUnchanged(ctx context.Context, expected []hostruntime.TeardownTerminal) bool {
	if pin == nil || len(pin.children) == 0 || len(pin.descriptor.Components) == 0 || len(expected) == 0 || len(expected) > 1024 || !checkpointLive(ctx) {
		return false
	}
	fd, err := unix.FcntlInt(uintptr(pin.children[len(pin.children)-1]), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return false
	}
	workspace := os.NewFile(uintptr(fd), pin.descriptor.Components[len(pin.descriptor.Components)-1].Path)
	defer workspace.Close()
	current, err := inventoryTerminals(ctx, workspace)
	return err == nil && slices.Equal(current, expected) && checkpointLive(ctx)
}

// Keep only the exact request digest between walks. The graph is a
// projection of the request and its digest cannot substitute for this pin.
type pairedRequestPin struct {
	digest string
	walks  int
}

func (pin *pairedRequestPin) compose(v inventoryPreview, root hostruntime.RecoveryRootDescriptor, profile hostruntime.Profile, limits hostruntime.FleetLimits) (hostruntime.RecoveryInventoryRequest, bool) {
	var zero hostruntime.RecoveryInventoryRequest
	if pin.walks >= 3 || v.Version != 2 || v.GenerationWorkspaceRole != hostruntime.RecoveryQualificationLane || len(v.Owners) == 0 || len(v.Owners) > 1024 {
		return zero, false
	}
	// The signed preview has already sorted the authenticated claims.
	// Refuse a different order instead of changing it during composition.
	for i := 1; i < len(v.Owners); i++ {
		if v.Owners[i-1].OwnerOperationID >= v.Owners[i].OwnerOperationID {
			return zero, false
		}
	}
	q := hostruntime.RecoveryInventoryRequest{
		Version: v.Version, GenerationWorkspaceRole: v.GenerationWorkspaceRole, NodeID: v.NodeID, Root: root,
		FleetProfile: profile, FleetLimits: limits, OldGeneration: v.OldGeneration, Owners: v.Owners,
	}
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > inventorycodec.MaxRequestBytes {
		return zero, false
	}
	digest := FileSHA256(raw)
	if pin.walks != 0 && digest != pin.digest {
		return zero, false
	}
	// Inspect the exact decoded bytes. Reject any lossy encoding and keep
	// nested slices and pointers independent of the authenticated inputs.
	decoded, err := inventorycodec.DecodeRequest(raw)
	if err != nil || !reflect.DeepEqual(decoded, q) {
		return zero, false
	}
	pin.digest = digest
	pin.walks++
	return decoded, true
}

// Offline experiment only. Requires a verified installation, bound decision,
// and independently observed owner receipts. The planner keeps its DATA lock
// for the entire comparison. Never emit the request.
func (p *planner) comparePairedInventoryLocked(signed inventoryExport, review inventoryReview, local inventoryObservation, host Host, revalidate func() bool) (inventoryPreview, error) {
	result, err := p.reviewPairedInventoryLocked(signed, review, local, host, revalidate)
	return result.preview, err
}

// Private, in-memory evidence only. Keep the two local digests distinct
// from the signed review. Neither is signed by the inventory issuer.
// An empty checkpoint digest denotes journal-only attribution.
type pairedInventoryReview struct {
	verifiedInventory
	inventoryPlanBinding
}

type pairedHistoryWalk struct {
	acceptance       hostruntime.QualificationProvenanceAcceptance
	verifyAcceptance func(context.Context) bool
	pin              *pairedRootPin
	graphDigest      string
	request          pairedRequestPin
	original         []hostruntime.TeardownTerminal
}

func (w *pairedHistoryWalk) inspect(p *planner, host Host, local inventoryObservation, v inventoryPreview, journal []hostruntime.RecoveryOwnerClaim, qualification inventoryWalkKeys, assignments string) (inventoryPairedIndex, bool) {
	var empty inventoryPairedIndex
	if p.env.Root != "/" || p.env.RootUID != 0 || p.env.heldData == nil || p.env.Drain == nil || p.shape != ShapeComplete || host.MachineIDHash != local.MachineIDHash || host.Hostname != local.Hostname ||
		p.ip.Digest != v.InstallPlanSHA256 || !pairedDecisionMatches(p.cp, local) || p.workload != WorkloadTeardownCompleted ||
		p.ip.SmokeProfile == nil || p.ip.Config.Runtime == nil {
		return empty, false
	}
	// This review requires a complete installation. A matching source file
	// cannot stand in for the installed profile during a late drain probe.
	installed, err := pinInventoryInput(p.ctx, p.fs, serviceinstall.TeardownConfigRoot+"/smoke-profile.json", maxConfigFile)
	if err != nil {
		return empty, false
	}
	defer installed.close()
	raw, err := installed.contents(p.ctx)
	if err != nil || sum(raw) != p.ip.SmokeProfile.SHA256 {
		return empty, false
	}
	profile, err := inventorycodec.DecodeTeardownProfile(raw, maxConfigFile)
	if err != nil {
		return empty, false
	}
	current, err := p.pinPairedRoot(host, profile.Workspace)
	if err != nil {
		return empty, false
	}
	if w.pin == nil {
		w.pin = current
	} else {
		defer current.close()
		if current.mount != w.pin.mount || current.descriptor.SHA256() != w.pin.descriptor.SHA256() {
			return empty, false
		}
	}
	if !p.pairedServicesStopped() || p.env.Drain(p.ctx, profile) != nil || !installed.matches(p.ctx) {
		return empty, false
	}
	root := w.pin.descriptor
	ws := root.Components[len(root.Components)-1]
	// The graph copies owner identities from its request. First compare
	// the signed source and fork subset against the actual local journal,
	// using a duplicate of the pinned descriptor rather than a path.
	fd, err := unix.FcntlInt(uintptr(w.pin.children[len(w.pin.children)-1]), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return empty, false
	}
	workspace := os.NewFile(uintptr(fd), ws.Path)
	defer workspace.Close()
	if p.ip.RuntimeTrust == nil {
		return empty, false
	}
	trust, ok := p.rootRecord(serviceinstall.TeardownConfigRoot+"/runtime-trust.json", maxConfigFile, 0600)
	if !ok || sum(trust) != p.ip.RuntimeTrust.SHA256 || !qualification.trustedBy(trust, v.NodeID) {
		return empty, false
	}
	accepted, err := hostruntime.VerifyAcceptedQualificationAt(p.ctx, workspace, profile, v.NodeID, qualification.ExecutionPublicKey, qualification.QualificationChallengeID, v.QualificationReceiptSHA256)
	generation := accepted.GenerationSHA256
	if err != nil || generation != v.OldGeneration.SHA256() || w.acceptance.Version != 0 && w.acceptance != accepted {
		return empty, false
	}
	if w.acceptance.Version == 0 {
		w.acceptance = accepted
		pin := w.pin
		// Borrow the held root only during this DATA-locked review. Each
		// comparison independently verifies the signed journals by descriptor.
		w.verifyAcceptance = func(ctx context.Context) bool {
			if len(pin.children) == 0 || !checkpointLive(ctx) {
				return false
			}
			dup, err := unix.FcntlInt(uintptr(pin.children[len(pin.children)-1]), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				return false
			}
			held := os.NewFile(uintptr(dup), ws.Path)
			defer held.Close()
			got, err := hostruntime.VerifyAcceptedQualificationAt(ctx, held, profile, v.NodeID, qualification.ExecutionPublicKey, qualification.QualificationChallengeID, v.QualificationReceiptSHA256)
			return err == nil && got == accepted && checkpointLive(ctx)
		}
	}
	observed, err := hostruntime.VerifyDeletedSnapshotOwnersAt(p.ctx, workspace)
	if err != nil || len(journal) == 0 || !slices.Equal(observed, journal) {
		return empty, false
	}
	ids := make([]string, len(v.Owners))
	for n, o := range v.Owners {
		ids[n] = o.OwnerOperationID
	}
	terminals, err := inventoryTerminals(p.ctx, workspace)
	if err != nil || !pairedTerminalsMatch(v.NodeID, generation, local.Owners, terminals) ||
		!pairedAssignmentsMatch(v, observed, terminals, assignments) {
		return empty, false
	}
	if w.original == nil {
		w.original = slices.Clone(terminals)
	} else if !slices.Equal(w.original, terminals) {
		return empty, false
	}
	q, ok := w.request.compose(v, root, profile, p.ip.Config.Runtime.Capacity)
	if !ok {
		return empty, false
	}
	graph, err := hostruntime.InspectTeardownPreviewLocked(p.ctx, q, p.env.heldData)
	if err != nil || !pairedOwnerResultsMatch(local.Owners, graph) {
		return empty, false
	}
	// Identical snapshot and fork sets alone do not rule out a change
	// elsewhere in the graph while the authority source was refreshed.
	digest := graph.SHA256()
	if digest == "" || (w.graphDigest != "" && w.graphDigest != digest) {
		return empty, false
	}
	w.graphDigest = digest
	proofs, ok := p.pairedOwnerReceipts(ws.Path, ids)
	if !ok || !checkpointDeletesMatch(proofs, graph) {
		return empty, false
	}
	bindings, exports, aborts := hostruntime.RebootNodeHeldBindings(graph)
	if len(exports) != 0 || len(aborts) != 0 {
		return empty, false
	}
	id := &Identity{Device: ws.Identity.Device, Inode: ws.Identity.Inode}
	history := p.deletedSnapshotHistory(ws.Path, id, q, graph, bindings)
	if history == nil {
		return empty, false
	}
	actual := inventoryPairedIndex{map[string]inventorySnapshotProof{}, hostruntime.RebootRestoreBindings(graph)}
	for _, item := range history {
		actual.snapshots[item.Binding.SnapshotID] = inventorySnapshotProof{Binding: item.Binding, CaptureSHA256: item.Capture.SHA256(), DeleteSHA256: item.Delete.SHA256()}
	}
	if len(actual.snapshots) != len(history) || p.ctx.Err() != nil {
		return empty, false
	}
	// Check the workspace name and terminal records again after the
	// graph walk, including the walk following the plan rebuild.
	if !w.pin.terminalsUnchanged(p.ctx, w.original) {
		return empty, false
	}
	after, err := p.pinPairedRoot(host, ws.Path)
	if err != nil {
		return empty, false
	}
	defer after.close()
	currentProfile, err := installed.contents(p.ctx)
	return actual, err == nil && sum(currentProfile) == p.ip.SmokeProfile.SHA256 &&
		after.mount == w.pin.mount && after.descriptor.SHA256() == root.SHA256()
}

func (p *planner) reviewPairedInventoryLocked(signed inventoryExport, review inventoryReview, local inventoryObservation, host Host, revalidate func() bool) (pairedInventoryReview, error) {
	if p.pairedOutput != nil {
		// A failed repeat review must not leave the previous result available.
		p.pairedOutput.close()
	}
	var walk pairedHistoryWalk
	defer func() {
		if walk.pin != nil {
			walk.pin.close()
		}
	}()
	var repeat func() bool
	verified, err := review.verify(p.ctx, signed, local, func(v inventoryPreview, journal []hostruntime.RecoveryOwnerClaim, qualification inventoryWalkKeys, assignments string) (inventoryPairedIndex, bool) {
		index, ok := walk.inspect(p, host, local, v, journal, qualification, assignments)
		if ok && walk.request.walks == 3 && p.pairedOutput != nil && p.blockedDigest != "" {
			// The verifier supplies an isolated decoded scope for each walk.
			// Retain the third scope only while this planner holds DATA.
			observed := local
			observed.Owners = slices.Clone(local.Owners)
			observed.Decision = slices.Clone(local.Decision)
			pinned := walk
			repeat = func() bool {
				// A new one-walk comparison cannot advance or reset the
				// original three-walk verification.
				next := pairedHistoryWalk{pin: pinned.pin, original: pinned.original, acceptance: pinned.acceptance}
				current, ok := next.inspect(p, host, observed, v, journal, qualification, assignments)
				return ok && next.request.walks == 1 && next.request.digest == pinned.request.digest &&
					next.graphDigest == pinned.graphDigest && current.matches(index)
			}
		}
		return index, ok
	}, revalidate)
	pin, request, graphDigest := walk.pin, walk.request, walk.graphDigest
	if err != nil || !checkpointLive(p.ctx) || request.walks != 3 || !hexDigest.MatchString(request.digest) || !hexDigest.MatchString(graphDigest) {
		return pairedInventoryReview{}, errInventoryPreview
	}
	binding := inventoryPlanBinding{requestSHA256: request.digest, graphSHA256: graphDigest}
	if p.blockedDigest != "" {
		var st unix.Stat_t
		if unix.Fstat(pin.children[len(pin.children)-1], &st) != nil || st.Nlink == 0 || !checkpointLive(p.ctx) {
			return pairedInventoryReview{}, errInventoryPreview
		}
		binding.blockedDigest = p.blockedDigest
		binding.workspace = pin.descriptor.Components[len(pin.descriptor.Components)-1].Path
		binding.identity = *identityOf(st)
		binding.blockers = slices.Clone(p.unattributed)
	}
	result := pairedInventoryReview{verifiedInventory: verified, inventoryPlanBinding: binding}
	if p.pairedOutput != nil && binding.blockedDigest != "" {
		// Keep the original chain pinned until the locked planner callback
		// returns. No descriptor escapes in the returned comparison result.
		p.pairedOutput.acceptance = walk.acceptance
		p.pairedOutput.verifyAcceptance = walk.verifyAcceptance
		p.pairedOutput.root = pin
		p.pairedOutput.terminals = slices.Clone(walk.original)
		p.pairedOutput.rebuild = revalidate
		p.pairedOutput.repeat = repeat
		p.pairedOutput.review = result
		p.pairedOutput.review.blockers = slices.Clone(binding.blockers)
		walk.pin = nil
	}
	return result, nil
}
