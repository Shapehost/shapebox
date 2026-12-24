//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"io"
	"maps"
	"os"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

const recoveryInventoryBytes = 128 << 30
const recoveryInventoryMetadata = 1 << 20

type recoveryInventoryFile struct {
	node RecoveryGraphNode
	raw  []byte
	stat unix.Stat_t
	used bool
}
type recoveryInventorySnapshot struct {
	teardown                bool
	previewForkRestarts     bool
	liveDevice              uint64
	liveStamp               fsidentity.Stamp
	directoryStats          map[string]unix.Stat_t
	special                 map[string]*recoverySpecial
	runtimeContexts         []RecoveryRuntimeContext
	contextDirs             map[string]bool
	root                    string
	files                   map[string]*recoveryInventoryFile
	dirs                    map[string]RecoveryRootComponent
	held                    []*os.File
	total                   int64
	metadataBytes           int64
	entries                 int
	edges                   []RecoveryGraphEdge
	qualificationReceipts   map[string]Receipt
	qualificationPoolClaims map[string]poolClaim
	// qualificationRetiring names the lone receipts a qualification history
	// prune left (journal intent already removed; see
	// qualification_history_retention.go).
	qualificationRetiring map[string]bool
	// routePaths names the one Route node of each operation whose route is
	// retired (T2): fleet/<owner>/retired-routes/<op>.json. Every other
	// route node is fleet/<op>.json (reboot_inventory_retired_routes_linux.go).
	routePaths map[string]string
}

func (s *recoveryInventorySnapshot) close() {
	for _, f := range s.held {
		f.Close()
	}
}
func inventoryFailure(reason string) error {
	return &RecoveryInventoryRefusal{Reason: reason}
}
func (s *recoveryInventorySnapshot) walk(ctx context.Context, fd int, relative string, device uint64) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	duplicate, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	directory := os.NewFile(uintptr(duplicate), relative)
	defer directory.Close()
	entries, e := directory.ReadDir(MaxRebootGraphNodes + 1)
	if e != nil && e != io.EOF {
		return e
	}
	s.entries += len(entries)
	if s.entries > MaxRebootGraphNodes {
		return inventoryFailure("entry bound")
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name := path.Join(relative, entry.Name())
		if !rebootPath(name, false) {
			return inventoryFailure("path")
		}
		if e := inventoryPathRefusal(name); e != nil {
			return e
		}
		var before unix.Stat_t
		if unix.Fstatat(fd, entry.Name(), &before, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return &RecoveryInventoryRefusal{Reason: "unsafe_object", Path: name}
		}
		kind := before.Mode & unix.S_IFMT
		if kind != unix.S_IFREG && kind != unix.S_IFDIR {
			if e := s.captureSpecial(name, before, device); e != nil {
				return e
			}
			continue
		}
		filefd, e := openInventoryRegularOrDirectory(fd, entry.Name(), before)
		if e != nil {
			return &RecoveryInventoryRefusal{Reason: "unsafe_object", Path: name}
		}
		f := os.NewFile(uintptr(filefd), name)
		identity, st, e := ownershipObjectFD(filefd)
		if e != nil || identity.Device != device || st.Mode&0022 != 0 {
			f.Close()
			return inventoryFailure("object identity")
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			if st.Mode&07000 != 0 {
				f.Close()
				return inventoryFailure("directory mode")
			}
			if e = unix.Flock(filefd, unix.LOCK_SH|unix.LOCK_NB); e != nil {
				f.Close()
				return ErrBusy
			}
			s.held = append(s.held, f)
			if s.directoryStats == nil {
				s.directoryStats = map[string]unix.Stat_t{}
			}
			s.directoryStats[path.Join(s.root, name)] = st
			s.dirs[name] = RecoveryRootComponent{Path: path.Join(s.root, name), Identity: identity, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 07777}
			if e = s.walk(ctx, filefd, name, device); e != nil {
				return e
			}
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size < 0 || st.Size > recoveryInventoryBytes-s.total {
			f.Close()
			return &RecoveryInventoryRefusal{Reason: "unsupported_object_or_byte_bound", Path: name}
		}
		s.total += st.Size
		hasher := sha256.New()
		var raw []byte
		if strings.HasSuffix(name, ".json") || strings.HasSuffix(name, "/firecracker.pid") {
			if strings.HasSuffix(name, "/firecracker.pid") && (st.Size < 1 || st.Size > 10) {
				f.Close()
				return inventoryFailure("jailer PID metadata bound")
			}
			if st.Size > recoveryInventoryMetadata || st.Size > MaxRebootContractBytes-s.metadataBytes {
				f.Close()
				return inventoryFailure("metadata bound")
			}
			s.metadataBytes += st.Size
			raw, e = io.ReadAll(io.LimitReader(f, recoveryInventoryMetadata+1))
			if e == nil {
				_, e = hasher.Write(raw)
			}
		} else {
			_, e = io.Copy(hasher, &inventoryContextReader{ctx: ctx, reader: io.LimitReader(f, st.Size+1)})
		}
		var after unix.Stat_t
		statErr := unix.Fstat(filefd, &after)
		f.Close()
		if e != nil || statErr != nil || !inventorySameStat(st, after) {
			return inventoryFailure("changed file")
		}
		s.files[name] = &recoveryInventoryFile{node: RecoveryGraphNode{Path: name, Identity: identity, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 07777, Links: uint64(st.Nlink), Size: st.Size, ContentSHA256: hex.EncodeToString(hasher.Sum(nil))}, raw: raw, stat: st}
	}
	return nil
}

type inventoryContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *inventoryContextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.reader.Read(p)
}
func (s *recoveryInventorySnapshot) consume(name, kind, owner string, out any) error {
	f := s.files[name]
	if f == nil || f.used || f.node.UID != 0 || f.node.Mode != 0600 || f.raw == nil {
		return inventoryFailure("missing or substituted " + kind)
	}
	if out != nil && decode(f.raw, out) != nil {
		return inventoryFailure("invalid " + kind)
	}
	f.used = true
	f.node.Kind = kind
	f.node.OwnerOperationID = owner
	return nil
}
func inspectRecoveryInventory(ctx context.Context, q RecoveryInventoryRequest) (RecoveryGraph, error) {
	return inspectRecoveryInventoryHeld(ctx, q, nil)
}

// inspectRecoveryInventoryHeld keeps the validated directory locks and inode
// pins until the recovery-only callback completes. It never opens a fleet or
// upgrades a lock by reopening an already-held directory.
func inspectRecoveryInventoryHeld(ctx context.Context, q RecoveryInventoryRequest, complete func(RecoveryGraph) error) (RecoveryGraph, error) {
	var callback func(RecoveryGraph, func() error) error
	if complete != nil {
		callback = func(g RecoveryGraph, _ func() error) error { return complete(g) }
	}
	return inspectRecoveryInventoryPinned(ctx, q, callback)
}

func inspectRecoveryInventoryPinned(ctx context.Context, q RecoveryInventoryRequest, complete func(RecoveryGraph, func() error) error) (RecoveryGraph, error) {
	return inspectRecoveryInventoryWithStamp(ctx, q, fsidentity.ObserveFD, complete, nil)
}

// InspectTeardownInventory accepts additional terminal evidence for read-only
// attribution of a retained workspace. It cannot issue recovery authority.
// Registration, reboot and collection always use the stricter recovery reader.
func InspectTeardownInventory(ctx context.Context, q RecoveryInventoryRequest) (RecoveryGraph, error) {
	return inspectRecoveryInventoryWithStamp(ctx, q, fsidentity.ObserveFD, nil, &teardownInspection{})
}

type teardownInspection struct {
	previewForkRestarts bool
	data                *os.File
}

// InspectTeardownInventoryLocked borrows the installer's exclusive DATA lock.
// An independent open and shared flock of the same inode would conflict with
// the caller. Never downgrade or close the caller's file description.
func InspectTeardownInventoryLocked(ctx context.Context, q RecoveryInventoryRequest, data *os.File) (RecoveryGraph, error) {
	return inspectTeardownLocked(ctx, q, data, false)
}

// InspectTeardownPreviewLocked is reserved for offline comparison. It also
// validates restarted local forks, which the plan and apply reader refuses.
func InspectTeardownPreviewLocked(ctx context.Context, q RecoveryInventoryRequest, data *os.File) (RecoveryGraph, error) {
	return inspectTeardownLocked(ctx, q, data, true)
}

func inspectTeardownLocked(ctx context.Context, q RecoveryInventoryRequest, data *os.File, preview bool) (RecoveryGraph, error) {
	if err := q.v3Refusal(); err != nil {
		return RecoveryGraph{}, err
	}
	if data == nil || data.Name() != q.Root.AllowedParent.Path {
		return RecoveryGraph{}, ErrInvalid
	}
	defer runtime.KeepAlive(data)
	graph, err := inspectRecoveryInventoryWithStamp(ctx, q, fsidentity.ObserveFD, nil, &teardownInspection{data: data, previewForkRestarts: preview})
	if err == nil && !fsidentity.ExclusiveFlockHeld(int(data.Fd()), q.Root.AllowedParent.Identity.Inode) {
		return RecoveryGraph{}, ErrBusy
	}
	return graph, err
}

func inspectRecoveryInventoryWithStamp(ctx context.Context, q RecoveryInventoryRequest, observe func(int, uint64) (fsidentity.Stamp, error), complete func(RecoveryGraph, func() error) error, teardown *teardownInspection) (RecoveryGraph, error) {
	var empty RecoveryGraph
	// Step 2 gate (design §7): no version 3 inventory before any root access.
	if e := q.v3Refusal(); e != nil {
		return empty, e
	}
	if !q.validGenerationRole() || q.NodeID == "" || len(q.NodeID) > 128 || !utf8.ValidString(q.NodeID) || strings.IndexFunc(q.NodeID, unicode.IsControl) >= 0 || ctx == nil || os.Geteuid() != 0 || !q.Root.Valid() || !rebootProfileValid(q.FleetProfile) || !q.FleetLimits.Valid() || !rebootGenerationValid(q.OldGeneration) || len(q.Owners) == 0 || len(q.Owners) > 1024 {
		return empty, ErrInvalid
	}
	root := q.Root.Components[len(q.Root.Components)-1]
	if q.FleetProfile.Workspace != root.Path || (!q.qualifiedLane() && (profileHash(q.FleetProfile) != q.OldGeneration.ProfileSHA256 || root.Identity.Inode != q.OldGeneration.WorkspaceInode)) || q.Root.FilesystemType != q.OldGeneration.FilesystemType {
		return empty, ErrInvalid
	}
	snapshot := recoveryInventorySnapshot{
		teardown: teardown != nil, previewForkRestarts: teardown != nil && teardown.previewForkRestarts,
		directoryStats: map[string]unix.Stat_t{}, root: root.Path,
		files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{},
	}
	defer snapshot.close()
	components := append([]RecoveryRootComponent{q.Root.AllowedParent}, q.Root.Components...)
	for i, component := range components {
		fd, e := openOwnershipPath(component.Path, unix.O_RDONLY|unix.O_DIRECTORY)
		if e != nil {
			return empty, e
		}
		f := os.NewFile(uintptr(fd), component.Path)
		snapshot.held = append(snapshot.held, f)
		identity, st, e := ownershipObjectFD(fd)
		if e != nil || !snapshot.componentMatches(q, fd, identity, component.Identity, observe) || st.Uid != component.UID || st.Gid != component.GID || st.Mode&07777 != component.Mode {
			return empty, inventoryFailure("registered ancestor changed")
		}
		snapshot.directoryStats[component.Path] = st
		if i == 0 && teardown != nil && teardown.data != nil {
			parentFD := int(teardown.data.Fd())
			parent, _, err := ownershipObjectFD(parentFD)
			if err != nil || parent != identity {
				return empty, inventoryFailure("installer lock identity")
			}
			if !fsidentity.ExclusiveFlockHeld(parentFD, parent.Inode) {
				return empty, ErrBusy
			}
			continue
		}
		if e = unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); e != nil {
			return empty, ErrBusy
		}
	}
	rootfd := int(snapshot.held[len(snapshot.held)-1].Fd())
	var fs unix.Statfs_t
	if unix.Fstatfs(rootfd, &fs) != nil || int64(fs.Type) != q.Root.FilesystemType {
		return empty, inventoryFailure("filesystem changed")
	}
	if e := snapshot.walk(ctx, rootfd, "", snapshot.liveDevice); e != nil {
		return empty, e
	}
	// Every object was pinned on the verified root device. Validate durable
	// records in the old boot's coordinates without rewriting signed bytes.
	snapshot.projectDevice(q.OldGeneration.WorkspaceDevice)
	if e := snapshot.refuseTransitionHistory(); e != nil {
		return empty, e
	}
	if e := snapshot.refuseRelinquishedHistory(); e != nil {
		return empty, e
	}
	if e := snapshot.refuseColdRecoveryHistory(); e != nil {
		return empty, e
	}
	graph := RecoveryGraph{Version: 1, FleetProfile: q.FleetProfile, FleetLimits: q.FleetLimits, FleetDirectory: snapshot.dirs["fleet"], RootDescriptorSHA256: q.Root.SHA256(), OldProfileSHA256: profileHash(q.FleetProfile), Owners: []RecoveryOwnerProfile{}, Nodes: []RecoveryGraphNode{}, Edges: []RecoveryGraphEdge{}}
	if q.qualifiedLane() {
		if !qualifiedLaneBinding(q.FleetProfile, q.OldGeneration, snapshot.dirs["qualification"]) {
			return empty, inventoryFailure("qualified lane binding")
		}
		graph.Version = 2
		graph.GenerationWorkspaceRole = RecoveryQualificationLane
		g := q.OldGeneration
		graph.QualifiedGeneration = &g
		graph.FleetProfileSHA256 = graph.OldProfileSHA256
		graph.OldProfileSHA256 = ""
	}
	if directory, exists := snapshot.dirs["persistent-network"]; exists {
		graph.NetworkDirectory = &directory
	}
	var binding workspaceProfileBinding
	if e := snapshot.consume("runtime-base-profile.json", "base", "", &binding); e != nil {
		return empty, e
	}
	if binding.Version != 1 || binding.ProfileSHA256 != graph.baseProfileHash() {
		return empty, inventoryFailure("base profile binding")
	}
	if e := snapshot.validateQualification(q, &graph); e != nil {
		return empty, e
	}
	if e := snapshot.validateRootArtifacts(q, root); e != nil {
		return empty, e
	}
	claims := map[string]RecoveryOwnerClaim{}
	for _, claim := range q.Owners {
		if !operationPattern.MatchString(claim.OwnerOperationID) || !operationPattern.MatchString(claim.ProjectID) || !operationPattern.MatchString(claim.MachineID) || claims[claim.OwnerOperationID].OwnerOperationID != "" {
			return empty, ErrInvalid
		}
		claims[claim.OwnerOperationID] = claim
	}
	routes := map[string]RecoveryFleetRoute{}
	for name, file := range snapshot.files {
		if path.Dir(name) != "fleet" {
			continue
		}
		id := strings.TrimSuffix(path.Base(name), ".json")
		if !operationPattern.MatchString(id) || name != "fleet/"+id+".json" {
			return empty, inventoryFailure("unknown fleet record")
		}
		var route RecoveryFleetRoute
		if e := snapshot.consume(name, "fleet", "pending", &route); e != nil {
			return empty, e
		}
		if route.OperationID != id || route.Version != 1 || route.ProfileSHA256 != graph.baseProfileHash() || claims[route.Owner].OwnerOperationID == "" {
			return empty, inventoryFailure("unclaimed route")
		}
		file.node.OwnerOperationID = route.Owner
		copyRoute := route
		file.node.Route = &copyRoute
		routes[id] = route
	}
	// Retired routes join the union: one Route node per operation.
	if e := snapshot.consumeRetiredRoutes(claims, graph.baseProfileHash(), routes); e != nil {
		return empty, e
	}
	for id, claim := range claims {
		route, ok := routes[id]
		if !ok || route.Owner != id {
			return empty, inventoryFailure("missing owner route")
		}
		owner := RecoveryOwnerProfile{Directory: snapshot.dirs["fleet/"+id], OwnerOperationID: id, ProjectID: claim.ProjectID, MachineID: claim.MachineID, RuntimeUID: route.RuntimeUID, RuntimeGID: route.RuntimeGID, NetworkMode: route.NetworkMode, RuntimeProfile: route.RuntimeProfile, RuntimeProfileSHA256: route.RuntimeProfileSHA256, RouteSHA256: snapshot.files["fleet/"+id+".json"].node.ContentSHA256}
		derived := q.FleetProfile
		derived.Workspace = path.Join(root.Path, "fleet", id)
		derived.UID = owner.RuntimeUID
		derived.GID = owner.RuntimeGID
		derived.PersistentNetworkMode = owner.NetworkMode
		derived.RuntimeProfile = cloneRuntimeProfile(owner.RuntimeProfile)
		derived.RuntimeProfileSHA256 = owner.RuntimeProfileSHA256
		owner.ProfileSHA256 = profileHash(derived)
		if _, ok = owner.derived(q.FleetProfile, q.FleetLimits); !ok || (owner.NetworkMode != "isolated_no_nic" && owner.NetworkMode != "restricted_ipv4_egress") {
			return empty, inventoryFailure("unsupported owner profile")
		}
		graph.Owners = append(graph.Owners, owner)
		if e := snapshot.validateOwner(ctx, q, owner, routes); e != nil {
			return empty, e
		}
	}
	if snapshot.teardown {
		if e := snapshot.inspectTeardownCaptures(q, routes); e != nil {
			return empty, e
		}
	}
	// A root restore reference no owner bound keeps its typed refusal.
	if e := snapshot.refuseUnboundRestoreReferences(); e != nil {
		return empty, e
	}
	// No unclassified file or empty foreign directory is silently omitted.
	if e := snapshot.validateQualificationPool(q, routes); e != nil {
		return empty, e
	}
	for name, file := range snapshot.files {
		if !file.used {
			return empty, inventoryFailure("unsupported record " + name)
		}
		graph.Nodes = append(graph.Nodes, file.node)
	}
	for name := range snapshot.dirs {
		if name == "fleet" || name == "persistent-network" || name == "qualification" || name == "qualification/operations" || name == "qualification/runs" || name == qualificationProvenanceDirectory || inventoryNodeHeldDirectory(name) || name == snapshotRestoreDirectory {
			continue
		}
		parts := strings.Split(name, "/")
		if len(parts) < 2 || parts[0] != "fleet" || claims[parts[1]].OwnerOperationID == "" {
			return empty, inventoryFailure("unsupported directory")
		}
		if len(parts) > 2 && !inventorySupportedFamily(parts[2]) {
			return empty, inventoryFailure("unsupported family " + parts[2])
		}
	}
	for name, object := range snapshot.special {
		if !object.used {
			return empty, &RecoveryInventoryRefusal{Reason: "orphan_nonregular", Path: name}
		}
	}
	graph.RuntimeContexts = snapshot.runtimeContexts
	sort.Slice(graph.RuntimeContexts, func(i, j int) bool {
		a, b := graph.RuntimeContexts[i], graph.RuntimeContexts[j]
		return a.OwnerOperationID+"/"+a.OperationID < b.OwnerOperationID+"/"+b.OperationID
	})
	graph.Edges = snapshot.edges
	for name := range snapshot.dirs {
		parts := strings.Split(name, "/")
		if len(parts) <= 3 || snapshot.contextDirs[name] {
			continue
		}
		covered := false
		for file := range snapshot.files {
			if strings.HasPrefix(file, name+"/") {
				covered = true
				break
			}
		}
		if !covered {
			return empty, inventoryFailure("unaccounted empty descendant")
		}
	}
	sort.Slice(graph.Owners, func(i, j int) bool { return graph.Owners[i].OwnerOperationID < graph.Owners[j].OwnerOperationID })
	sort.Slice(graph.Nodes, func(i, j int) bool { return graph.Nodes[i].key() < graph.Nodes[j].key() })
	sort.Slice(graph.Edges, func(i, j int) bool { return graph.Edges[i].key() < graph.Edges[j].key() })
	graph.projectDevice(root.Identity.Device)
	snapshot.projectDevice(snapshot.liveDevice)
	if !graph.Valid() {
		return empty, inventoryFailure("graph validation")
	}
	// Re-observe names and every inode/content while locks remain held. An
	// advisory lock is not sufficient against an uncooperative namespace writer.
	second := recoveryInventorySnapshot{root: root.Path, files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{}}
	defer second.close()
	if e := second.walk(ctx, rootfd, "", snapshot.liveDevice); e != nil {
		return empty, e
	}
	if len(snapshot.files) != len(second.files) || len(snapshot.dirs) != len(second.dirs) || len(snapshot.special) != len(second.special) {
		return empty, inventoryFailure("inventory changed")
	}
	for name, file := range snapshot.files {
		other := second.files[name]
		if other == nil || !inventorySameStat(file.stat, other.stat) || file.node.ContentSHA256 != other.node.ContentSHA256 {
			return empty, inventoryFailure("file changed during inspection")
		}
	}
	for name, object := range snapshot.special {
		other := second.special[name]
		if other == nil || !inventorySameStat(object.stat, other.stat) {
			return empty, inventoryFailure("nonregular changed during inspection")
		}
	}
	for name, directory := range snapshot.dirs {
		if second.dirs[name] != directory {
			return empty, inventoryFailure("directory changed during inspection")
		}
	}
	namedDirectories := append(components, graph.FleetDirectory)
	if graph.NetworkDirectory != nil {
		namedDirectories = append(namedDirectories, *graph.NetworkDirectory)
	}
	for _, component := range namedDirectories {
		fd, e := openOwnershipPath(component.Path, unix.O_RDONLY|unix.O_DIRECTORY)
		if e != nil {
			return empty, inventoryFailure("named root replaced")
		}
		identity, st, e := ownershipObjectFD(fd)
		matches := e == nil && snapshot.componentMatches(q, fd, identity, component.Identity, observe)
		unix.Close(fd)
		if !matches || st.Uid != component.UID || st.Gid != component.GID || st.Mode&07777 != component.Mode {
			return empty, inventoryFailure("named root identity changed")
		}
	}
	if complete != nil {
		if e := ctx.Err(); e != nil {
			return empty, e
		}
		if e := complete(graph, func() error { return snapshot.revalidateMetadata(ctx) }); e != nil {
			return empty, e
		}
	}
	return graph, nil
}

// inventoryPathRefusal is the walk's name-only verdict on one root-relative
// path: the root-context, fleet-name and owner-family tables, in walk order.
// nil means the name is admitted for content validation, not accepted.
func inventoryPathRefusal(name string) error {
	parts := strings.Split(name, "/")
	if parts[0] != "fleet" && parts[0] != "persistent-network" && parts[0] != "qualification" && parts[0] != qualificationProvenanceDirectory && !inventoryNodeHeldRoot(parts[0]) && parts[0] != snapshotRestoreDirectory && name != "runtime-base-profile.json" {
		if reason, ok := inventoryRefusedRootContexts[parts[0]]; ok {
			return &RecoveryInventoryRefusal{Reason: reason, Path: name}
		}
		return &RecoveryInventoryRefusal{Reason: "unsupported_root_context", Path: name}
	}
	if len(parts) > 1 && parts[0] == "fleet" {
		ownerOrRoute := strings.TrimSuffix(parts[1], ".json")
		if !operationPattern.MatchString(ownerOrRoute) {
			return inventoryFailure("unknown fleet path")
		}
	}
	// Refuse by exact store location before opening even a malformed
	// record. The teardown planner shares this check with both walks.
	if len(parts) >= 4 && parts[0] == "fleet" && operationPattern.MatchString(parts[1]) && parts[2] == "checkpoint-artifacts" {
		if len(parts) == 4 && inventoryPhaseID(parts[3], ".export-hold.json") {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointExportHistory, Path: name}
		}
		if len(parts) == 5 && operationPattern.MatchString(parts[3]) && parts[4] == "import.json" {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointImportHistory, Path: name}
		}
	}
	if parts[0] == "persistent-network" && len(parts) > 2 {
		return inventoryFailure("network nested namespace")
	}
	if parts[0] == "fleet" && len(parts) >= 3 && !inventorySupportedFamily(parts[2]) {
		if inventoryTransitionFamily(parts[2]) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalTransitionHistory, Path: name}
		}
		if inventoryColdRecoveryFamily(parts[2]) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalColdRecoveryHistory, Path: name}
		}
		if reason, ok := inventoryRefusedOwnerFamilies[parts[2]]; ok {
			return &RecoveryInventoryRefusal{Reason: reason, Path: name}
		}
		return &RecoveryInventoryRefusal{Reason: "unsupported_family", Path: name}
	}
	return nil
}

// RecoveryInventoryPathVerdict exposes inventoryPathRefusal read-only for
// the CKP-02 teardown planner (slice T2), so the planner and the reader
// classify families from one table. A non-nil result is a
// *RecoveryInventoryRefusal naming the typed or generic reason.
func RecoveryInventoryPathVerdict(name string) error {
	if !rebootPath(name, false) {
		return inventoryFailure("path")
	}
	return inventoryPathRefusal(name)
}

func inventorySupportedFamily(name string) bool {
	switch name {
	case "checkpoint-collections", "checkpoint-cleanup-files", "guest-exec", "guest-exec-jobs", "persistent", "persistent-lineage", "persistent-ownership", "persistent-checkpoints", "checkpoint-artifacts", "checkpoint-captures", "persistent-disks", persistentShutdownFamily, tenantNetworkReleasedFamily, fleetRetiredRouteFamily, execRetirementFamily, persistentRecoveryFamily, guestFileFamily,
		resumeRetirementFamily, resumeQuarantineFamily, resumeDisposalFamily, resumeRetirementRefusalFamily,
		ordinaryRecoveryFamily, ordinaryDisposalFamily, ordinaryQuarantineFamily, ordinaryCleanupFamily,
		// The owner-root restore and import markers and the import
		// allocation journal (CKP-06 R1, reboot_inventory_restore_linux.go).
		restoreMarkerName, restorePreparedMarkerName, importMarkerName, importPreparedMarkerName, importDisksMarkerName, importAllocationFamily,
		// The restricted warm resume's rebind journal (CKP-06 N2,
		// reboot_inventory_checkpoint_network_linux.go).
		checkpointNetworkFamily,
		// A completed machine delete (CKP-99, CKP-06 D1,
		// reboot_inventory_deletions_linux.go).
		persistentDeletionFamily,
		// A completed checkpoint delete (CKP-102, design CD1,
		// reboot_inventory_checkpoint_deletions_linux.go).
		checkpointCleanupFamily:
		return true
	}
	return false
}

func (s *recoveryInventorySnapshot) validateOwner(ctx context.Context, q RecoveryInventoryRequest, owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	for name, directory := range s.dirs {
		if strings.HasPrefix(name, base) && directory.UID != 0 && directory.UID != owner.RuntimeUID {
			return inventoryFailure("foreign directory owner")
		}
	}

	// A completed checkpoint delete holds only its version 1 history
	// (CKP-102, design CD1); refuse anything else by name first.
	if e := s.checkpointDeletionScope(owner); e != nil {
		return e
	}
	prepared := map[string]PersistentOwnership{}
	launched := map[string]LaunchedOwnership{}
	starts := map[string]PersistentStatus{}
	intents := map[string]PersistentStatus{}
	stops := map[string]PersistentStatus{}
	stopIntents := map[string]PersistentStatus{}
	suspends := map[string]SuspendCommand{}
	suspended := map[string]SuspendResult{}
	resumes := map[string]ResumeCommand{}
	resumed := map[string]ResumeResult{}
	exited := map[string]checkpoint.ExitProof{}
	restarts := map[string]map[string]restartRecord{}
	history := newInventoryResumeHistory()
	ordinary := newInventoryOrdinaryHistory()
	aborts := newInventoryCheckpointAborts()
	suspendAborts := newInventorySuspendAborts()
	for name := range s.files {
		if !strings.HasPrefix(name, base) {
			continue
		}
		relative := strings.TrimPrefix(name, base)
		parts := strings.Split(relative, "/")
		if len(parts) != 2 {
			continue
		}
		family, leaf := parts[0], parts[1]
		parse := func(kind string, value any) error { return s.consume(name, kind, owner.OwnerOperationID, value) }
		switch family {
		case "persistent":
			var value PersistentStatus
			if e := parse("result", &value); e != nil {
				return e
			}
			route, ok := routes[value.OperationID]
			if !ok || route.Owner != owner.OwnerOperationID || value.Version != 1 || value.Scope != "persistent_linux_runtime" || value.CommandSHA256 != route.CommandSHA256 || value.ProfileSHA256 != owner.ProfileSHA256 || !sameRuntimeProfile(value.RuntimeProfile, owner.RuntimeProfile) || value.NetworkMode != owner.NetworkMode || !checkpointTime(value.StartedAt) {
				return inventoryFailure("persistent identity")
			}
			switch leaf {
			case value.OperationID + ".intent.json":
				if value.State != "starting" || value.Shutdown != nil || value.GuestBootID != "" || value.StoppedAt != nil || snapshotHash(value.Evidence) != snapshotHash(Evidence{}) {
					return inventoryFailure("start intent")
				}
				intents[value.OperationID] = value
			case value.OperationID + ".started.json":
				if !value.ValidObservation() || value.State != "running" {
					return inventoryFailure("start result")
				}
				starts[value.OperationID] = value
			case value.OperationID + ".stop-intent.json":
				if !value.ValidObservation() || value.State != "running" || value.Shutdown != nil {
					return inventoryFailure("stop intent")
				}
				stopIntents[value.OperationID] = value
			case value.OperationID + ".stopped.json":
				if !value.ValidObservation() || value.State != "stopped" {
					return inventoryFailure("stop result")
				}
				stops[value.OperationID] = value
			default:
				return inventoryFailure("unsupported persistent phase")
			}
		case "persistent-ownership":
			if strings.HasSuffix(leaf, ".prepared.json") {
				var v PersistentOwnership
				if e := parse("ownership", &v); e != nil {
					return e
				}
				route, ok := routes[v.OperationID]
				if !ok || route.Owner != owner.OwnerOperationID || leaf != v.OperationID+".prepared.json" || v.Validate() != nil || v.ProfileSHA256 != owner.ProfileSHA256 || v.CommandSHA256 != route.CommandSHA256 || v.RuntimeUID != owner.RuntimeUID || v.RuntimeGID != owner.RuntimeGID || v.BootID != q.OldGeneration.BootID || v.NetworkMode != owner.NetworkMode {
					return inventoryFailure("prepared provenance")
				}
				prepared[v.OperationID] = v
			} else if strings.HasSuffix(leaf, ".launched.json") {
				var v LaunchedOwnership
				if e := parse("ownership", &v); e != nil {
					return e
				}
				if leaf != v.OperationID+".launched.json" {
					return inventoryFailure("launch filename")
				}
				launched[v.OperationID] = v
			} // containment is consumed after prepared identities are known.
		case "persistent-lineage":
			var value restartRecord
			if e := parse("intent", &value); e != nil {
				return e
			}
			if !value.valid() || value.ProfileSHA256 != owner.ProfileSHA256 || value.Spec.DiskOwnerOperationID != owner.OwnerOperationID || value.Spec.ColdOrigin != nil {
				return inventoryFailure("restart provenance")
			}
			suffix := strings.TrimPrefix(leaf, value.Spec.OperationID)
			if strings.HasSuffix(leaf, ".successor.json") || strings.HasSuffix(leaf, ".retired.json") {
				suffix = strings.TrimPrefix(leaf, value.Spec.PreviousOperationID)
			}
			switch suffix {
			case ".intent.json", ".prepared.json", ".successor.json", ".retired.json", ".launch.json":
			default:
				return inventoryFailure("restart phase")
			}
			// TrimPrefix also returns a bare suffix unchanged. A second,
			// unprefixed file must never overwrite a phase in the preview.
			if s.previewForkRestarts && routes[owner.OwnerOperationID].RestoreManifestSHA256 != "" &&
				(leaf == suffix || s.files[name].node.ContentSHA256 != snapshotHash(value)) {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreRecord, Path: name}
			}
			if restarts[value.Spec.OperationID] == nil {
				restarts[value.Spec.OperationID] = map[string]restartRecord{}
			}
			restarts[value.Spec.OperationID][suffix] = value
		case "persistent-checkpoints":
			if s.teardownStopPhase(leaf) {
				// Consumed only after the checkpoint deletion has been bound.
				continue
			}
			if handled, e := suspendAborts.parse(name, leaf, owner, parse); handled {
				if e != nil {
					return e
				}
				continue
			}
			if handled, e := aborts.parse(name, leaf, owner, parse); handled {
				if e != nil {
					return e
				}
				continue
			}
			if handled, e := ordinary.parse(leaf, owner, parse); handled {
				if e != nil {
					return e
				}
				continue
			}
			if handled, e := history.parse(leaf, owner, parse); handled {
				if e != nil {
					return e
				}
				continue
			}
			switch {
			case strings.HasSuffix(leaf, ".suspend-intent.json"):
				var v SuspendCommand
				if e := parse("intent", &v); e != nil {
					return e
				}
				if !v.Valid() || v.ColdOrigin != nil || leaf != v.Source.SuspendOperationID+".suspend-intent.json" || v.Source.ProfileSHA256 != owner.ProfileSHA256 || v.Source.DiskOwnerOperationID != owner.OwnerOperationID || v.Source.NodeID != q.NodeID || v.Source.NodeGenerationSHA256 != q.OldGeneration.hash() || v.Source.ProjectID != owner.ProjectID || v.Source.MachineID != owner.MachineID || v.Compatibility.HostBootID != q.OldGeneration.BootID {
					return inventoryFailure("suspend identity")
				}
				expectedInitrd := ""
				if q.FleetProfile.Initrd != nil {
					expectedInitrd = q.FleetProfile.Initrd.SHA256
				}
				if v.Source.FirecrackerSHA256 != q.FleetProfile.Firecracker.SHA256 || v.Source.JailerSHA256 != q.FleetProfile.Jailer.SHA256 || v.Source.KernelSHA256 != q.FleetProfile.Kernel.SHA256 || v.Source.RootFSSHA256 != q.FleetProfile.RootFS.SHA256 || v.Source.DataDiskSHA256 != q.FleetProfile.DataDisk.SHA256 || v.Source.InitrdSHA256 != expectedInitrd {
					return inventoryFailure("source artifact pins")
				}
				suspends[v.Source.SuspendOperationID] = v
			case strings.HasSuffix(leaf, ".suspended.json"):
				var v SuspendResult
				if e := parse("result", &v); e != nil {
					return e
				}
				if !v.ValidFor(v.Command) || leaf != v.Command.Source.SuspendOperationID+".suspended.json" {
					return inventoryFailure("suspend result")
				}
				suspended[v.Command.Source.SuspendOperationID] = v
			case strings.HasSuffix(leaf, ".resume-intent.json"):
				var v ResumeCommand
				if e := parse("intent", &v); e != nil {
					return e
				}
				if !v.Valid() || leaf != v.Identity.OperationID+".resume-intent.json" || v.ProfileSHA256 != owner.ProfileSHA256 {
					return inventoryFailure("resume identity")
				}
				resumes[v.Identity.OperationID] = v
			case strings.HasSuffix(leaf, ".resume-exited.json"):
				var v checkpoint.ExitProof
				if e := parse("result", &v); e != nil {
					return e
				}
				if leaf != v.Runtime.OperationID+".resume-exited.json" || !digestPattern.MatchString(v.ReceiptSHA256) || !checkpointTime(v.ExitedAt) {
					return inventoryFailure("resume exit identity")
				}
				exited[v.Runtime.OperationID] = v
			case strings.HasSuffix(leaf, ".resumed.json"):
				var v ResumeResult
				if e := parse("result", &v); e != nil {
					return e
				}
				if !v.ValidFor(v.Command) || leaf != v.Command.Identity.OperationID+".resumed.json" {
					return inventoryFailure("resume result")
				}
				resumed[v.Command.Identity.OperationID] = v
			default:
				return inventoryFailure("unsupported checkpoint phase")
			}
		}
	}
	// A completed checkpoint delete (CKP-102, design CD1), first: it holds
	// only its allowlisted families and refuses a machine delete or ordinary
	// cleanup beside it. Its authority and store collections are bound below,
	// once the checkpoint records are.
	checkpointDeleted, e := s.parseCheckpointDeletion(q, owner, routes, stops)
	if e != nil {
		return e
	}
	// A completed delete (CKP-99, CKP-06 D1), first: a deleted owner may
	// hold only the allowlisted families, so any other history refuses
	// deleted_owner_history before its own adapter runs. The guest file and
	// exec retirement families are composed with the delete here (D2) and
	// judged by their own adapters below.
	deleted, e := s.inspectDeletion(owner, routes, stops, restarts)
	if e != nil {
		return e
	}
	// Restore and import records (CKP-06 R1), before the route closure, so
	// an unfinished restore refuses with its typed reason.
	if e := s.inspectRestore(q, owner, routes, prepared); e != nil {
		return e
	}
	if s.teardown && deleted != nil && routes[owner.OwnerOperationID].RestoreManifestSHA256 != "" {
		if e := s.inspectDeletedFork(q, owner, deleted, routes, prepared, launched, stops, restarts); e != nil {
			return e
		}
	}
	cleaned, e := s.parseOrdinaryCleanup(owner, routes)
	if e != nil {
		return e
	}
	collected, e := s.inspectCheckpointCollections(q, owner, prepared, launched, suspended, resumed, exited, history)
	if e != nil {
		return e
	}
	retiredResumes := map[string]bool{}
	for _, result := range collected {
		retiredResumes[result.Command.Resume.Command.Identity.OperationID] = true
	}
	if e := s.inspectResumeRetirements(q, owner, routes, resumes, suspended, history); e != nil {
		return e
	}
	if e := s.inspectCheckpointAborts(q, owner, routes, aborts, suspended); e != nil {
		return e
	}
	if cleaned != nil {
		// A cleaned owner: its runtimes and checkpoint payloads were removed
		// by the exact completed cleanup bound here.
		if e := s.bindOrdinaryCleanup(ctx, owner, cleaned, suspends, suspended, resumes, resumed, prepared, collected, restarts, history, ordinary); e != nil {
			return e
		}
		ordinary.cleaned = cleaned
	}
	if e := s.inspectOrdinaryResumes(q, owner, routes, resumes, suspends, suspended, prepared, launched, resumed, exited, history, ordinary); e != nil {
		return e
	}
	// N3, LNX-18 (a): a fresh create's kernel intent is history of exactly
	// one start of this owner, bound to its prepared record or, for a start
	// that failed cleanly before it, to that start's never-started terminal.
	// An interrupted create's kernel intent stays unconsumed and refuses.
	for name := range s.files {
		leaf := strings.TrimPrefix(name, base+"persistent-ownership/")
		if leaf == name || strings.Contains(leaf, "/") || !strings.HasSuffix(leaf, createKernelIntentSuffix) {
			continue
		}
		var k CreateKernelIntent
		if e := s.consume(name, "ownership", owner.OwnerOperationID, &k); e != nil {
			return e
		}
		route, ok := routes[k.OperationID]
		if !ok || route.Owner != owner.OwnerOperationID || leaf != k.OperationID+createKernelIntentSuffix || k.Validate() != nil || k.CommandSHA256 != route.CommandSHA256 || k.ProfileSHA256 != owner.ProfileSHA256 || k.NetworkMode != owner.NetworkMode || k.BootID != q.OldGeneration.BootID {
			return inventoryFailure("kernel intent provenance")
		}
		if p, ok := prepared[k.OperationID]; ok {
			if p.Helper != k.Helper || p.BootID != k.BootID || p.Work != k.Work || p.PreparedAtUTC.Before(k.IntendedAtUTC) {
				return inventoryFailure("kernel intent identity")
			}
		} else if stopped, ok := stops[k.OperationID]; !ok || stopped.StartedSuccessfully() || stopped.StartedAt.After(k.IntendedAtUTC) {
			return inventoryFailure("kernel intent without its start")
		}
		s.edge("command_parent", name, s.routePath(k.OperationID))
	}
	for id, value := range launched {
		p, ok := prepared[id]
		if !ok || value.Validate(p) != nil {
			return inventoryFailure("launch without exact preparation")
		}
	}
	for id, p := range prepared {
		if _, ok := launched[id]; !ok {
			return inventoryFailure("unproven launch")
		}
		containment := base + "persistent-ownership/" + id + ".containment.json"
		if s.files[containment] != nil {
			var value PersistentContainment
			if e := s.consume(containment, "ownership", owner.OwnerOperationID, &value); e != nil {
				return e
			}
			if !value.ValidFor(p) {
				return inventoryFailure("containment identity")
			}
		}
		// A collected runtime, a disposed ordinary failed copy or a runtime
		// removed by a completed ordinary cleanup is absent.
		retired := retiredResumes[id] || ordinary.runtimeRemoved(id) || cleaned.removed(id) || deleted.removed(id) || checkpointDeleted.removed(id)
		for _, phases := range restarts {
			record := phases[".intent.json"]
			if record.Spec.PreviousOperationID == id && len(phases) == 5 {
				if _, ok := stops[id]; !ok {
					return inventoryFailure("retired predecessor missing stop")
				}
				if record.Root.Device != p.RootDisk.Device || record.Root.Inode != p.RootDisk.Inode || record.Root.Bytes != p.RootSize || record.Data.Device != p.DataDisk.Device || record.Data.Inode != p.DataDisk.Inode || record.Data.Bytes != p.DataSize {
					return inventoryFailure("restart source seal identity")
				}
				retired = true
			}
		}
		if retired {
			prefix := base + "persistent-disks/" + id
			for name := range s.files {
				if strings.HasPrefix(name, prefix+"/") {
					return inventoryFailure("retired predecessor still present")
				}
			}
			for name := range s.dirs {
				if name == prefix || strings.HasPrefix(name, prefix+"/") {
					return inventoryFailure("retired predecessor directory remains")
				}
			}
			continue
		}
		runtime := base + "persistent-disks/" + id
		jail := runtime + "/jails/firecracker/" + id + "/root"
		if s.dirs[runtime].Identity != p.Work || s.dirs[jail].Identity != p.Jail {
			return inventoryFailure("runtime directory provenance")
		}
		// A retained jailer PID is historical provenance only. Its absence is not
		// evidence of process exit; its presence never authorizes a signal.
		pidPath := jail + "/firecracker.pid"
		if f := s.files[pidPath]; f != nil {
			pid := launched[id].Process.PID
			if f.used || pid <= 0 || int64(pid) > 2147483647 || string(f.raw) != strconv.Itoa(pid) || f.node.UID != 0 || f.node.GID != owner.Directory.GID || f.node.Mode != 0600 {
				return inventoryFailure("jailer PID provenance")
			}
			f.used = true
			f.node.Kind = "ownership"
			f.node.OwnerOperationID = owner.OwnerOperationID
			s.edge("command_parent", pidPath, base+"persistent-ownership/"+id+".launched.json")
		}
		for _, item := range []struct {
			name     string
			identity ObjectIdentity
			size     int64
		}{{"root.ext4", p.RootDisk, p.RootSize}, {"data.ext4", p.DataDisk, p.DataSize}} {
			f := s.files[jail+"/"+item.name]
			if f == nil || f.used || f.node.Identity != item.identity || f.node.Size != item.size || f.node.UID != owner.RuntimeUID || f.node.GID != owner.RuntimeGID || f.node.Mode != 0600 {
				return inventoryFailure("retained disk provenance")
			}
			f.used = true
			f.node.Kind = "disk"
			f.node.OwnerOperationID = owner.OwnerOperationID
		}
		for _, artifact := range []struct {
			relative       string
			pin            Artifact
			mode, uid, gid uint32
		}{
			{runtime + "/firecracker", q.FleetProfile.Firecracker, 0555, 0, 0},
			{runtime + "/jailer", q.FleetProfile.Jailer, 0555, 0, 0},
			{jail + "/vmlinux", q.FleetProfile.Kernel, 0600, owner.RuntimeUID, owner.RuntimeGID},
		} {
			if e := s.pinnedArtifact(artifact.relative, owner.OwnerOperationID, artifact.pin, artifact.mode, artifact.uid, artifact.gid); e != nil {
				return e
			}
		}
		if q.FleetProfile.Initrd != nil {
			if e := s.pinnedArtifact(jail+"/initrd", owner.OwnerOperationID, *q.FleetProfile.Initrd, 0600, owner.RuntimeUID, owner.RuntimeGID); e != nil {
				return e
			}
		}
		executable := s.files[jail+"/firecracker"]
		if executable == nil || executable.used || (executable.node.UID != 0 && executable.node.UID != owner.RuntimeUID) || executable.node.Identity != launched[id].Executable || executable.node.ContentSHA256 != q.FleetProfile.Firecracker.SHA256 || executable.node.Mode&0111 == 0 {
			return inventoryFailure("retained executable provenance")
		}
		executable.used = true
		executable.node.Kind = "artifact"
		executable.node.OwnerOperationID = owner.OwnerOperationID
	}
	for id, route := range routes {
		if route.Owner != owner.OwnerOperationID {
			continue
		}
		if _, retired := history.retired[id]; retired {
			// Bound by inspectResumeRetirements: a never-launched warm alias
			// has no runtime preparation to link.
			s.edge("command_parent", s.routePath(route.OperationID), s.routePath(route.Owner))
			continue
		}
		if aborts.routed(id) {
			// Bound by inspectCheckpointAborts: the warm alias of a resume
			// refused and fenced before its claim never launched.
			s.edge("command_parent", s.routePath(route.OperationID), s.routePath(route.Owner))
			continue
		}
		if command, ok := resumes[id]; ok && ordinary.terminals[id].Command.Version != 0 {
			// Bound by inspectOrdinaryResumes: the warm alias of a launched,
			// never-acknowledged attempt with an accepted terminal receipt.
			if route.CommandSHA256 != command.SHA256() || route.RestoreManifestSHA256 != "" {
				return inventoryFailure("ordinary terminal route closure")
			}
		} else if ok {
			result, done := resumed[id]
			source, exists := suspended[command.Manifest.Source.SuspendOperationID]
			if !done || !exists || !result.ValidFor(command) || command.ManifestSHA256 != source.Manifest.SHA256() || route.CommandSHA256 != command.SHA256() || route.RestoreManifestSHA256 != "" {
				return inventoryFailure("warm route closure")
			}
		} else {
			intent, ok := intents[id]
			started, startedOK := starts[id]
			if !ok || !startedOK || !intent.StartedAt.Equal(started.StartedAt) {
				return inventoryFailure("ordinary route closure")
			}
			if id != owner.OwnerOperationID && restarts[id] == nil {
				return inventoryFailure("missing restart lineage")
			}
		}
		if route.OperationID != route.Owner {
			s.edge("command_parent", s.routePath(route.OperationID), s.routePath(route.Owner))
		}
		s.edge("command_parent", base+"persistent-ownership/"+id+".prepared.json", s.routePath(id))
		s.edge("command_parent", base+"persistent-ownership/"+id+".launched.json", base+"persistent-ownership/"+id+".prepared.json")
		if _, ok := prepared[id]; !ok {
			return inventoryFailure("missing runtime preparation")
		}
	}
	for id := range starts {
		if _, ok := intents[id]; !ok {
			return inventoryFailure("orphan started record")
		}
	}
	for id, intent := range stopIntents {
		start, ok := starts[id]
		if !ok || snapshotHash(intent) != snapshotHash(start) {
			return inventoryFailure("stop intent differs")
		}
		if _, ok := stops[id]; !ok {
			return inventoryFailure("unfinished stop")
		}
	}
	for id, stop := range stops {
		start, ok := starts[id]
		if !ok || !stop.StartedAt.Equal(start.StartedAt) {
			return inventoryFailure("orphan stopped record")
		}
	}
	successors := map[string]string{}
	for id, phases := range restarts {
		if len(phases) != 5 {
			return inventoryFailure("incomplete restart")
		}
		initial, ok := phases[".intent.json"]
		if !ok {
			return inventoryFailure("restart intent missing")
		}
		for _, phase := range phases {
			if !sameRestartRecord(initial, phase) {
				return inventoryFailure("restart phases differ")
			}
		}
		previousID := initial.Spec.PreviousOperationID
		if successors[previousID] != "" {
			return inventoryFailure("multiple restart successors")
		}
		successors[previousID] = id
		if initial.Spec.Generation > 2 {
			prior := restarts[previousID][".intent.json"]
			if prior.Spec.Generation+1 != initial.Spec.Generation || prior.Spec.DiskOwnerOperationID != owner.OwnerOperationID {
				return inventoryFailure("restart generation gap")
			}
		}
		for suffix := range phases {
			recordPathID := id
			if suffix == ".successor.json" || suffix == ".retired.json" {
				recordPathID = previousID
			}
			s.edge("command_parent", base+"persistent-lineage/"+recordPathID+suffix, s.routePath(id))
		}
		route, ok := routes[id]
		previous, exists := routes[initial.Spec.PreviousOperationID]
		if !ok || !exists || route.Owner != owner.OwnerOperationID || previous.Owner != owner.OwnerOperationID || route.CommandSHA256 != initial.Spec.CommandSHA256 || previous.CommandSHA256 != initial.Spec.PreviousCommandSHA256 {
			return inventoryFailure("restart route binding")
		}
		if _, ok = stopIntents[initial.Spec.PreviousOperationID]; !ok {
			return inventoryFailure("restart missing stop intent")
		}
		if _, ok = stops[initial.Spec.PreviousOperationID]; !ok {
			return inventoryFailure("restart predecessor not stopped")
		}
	}
	// CKP-105 S5a: a settled suspend abort leaves suspends; any other
	// unsettled suspend refuses with its typed reason.
	if e := s.inspectSuspendAborts(owner, routes, suspendAborts, suspends, suspended, resumes, prepared, launched); e != nil {
		return e
	}
	if len(resumes) != len(resumed)+len(history.retired)+len(ordinary.terminals) || len(suspends) != len(suspended) {
		return inventoryFailure("incomplete checkpoint")
	}
	if checkpointDeleted != nil {
		// The writer's own authority rule over the inventoried history.
		if e := s.bindCheckpointDeletionAuthority(checkpointDeleted, owner, suspends, suspended, resumes, resumed, aborts); e != nil {
			return e
		}
	}
	for id, command := range suspends {
		result, ok := suspended[id]
		if !ok || !result.ValidFor(command) {
			return inventoryFailure("suspend phases differ")
		}
		sourceRoute, ok := routes[command.Source.StartOperationID]
		if !ok || sourceRoute.Owner != owner.OwnerOperationID || sourceRoute.CommandSHA256 != command.Source.StartCommandSHA256 {
			return inventoryFailure("suspend route binding")
		}
		sourcePrepared, exists := prepared[command.Source.StartOperationID]
		sourceLaunch := launched[command.Source.StartOperationID]
		if !exists || !inventoryRuntimeMatches(result.SourceExit.Runtime, sourcePrepared, sourceLaunch) {
			return inventoryFailure("source exit runtime identity")
		}
		s.edge("command_parent", base+"persistent-checkpoints/"+id+".suspend-intent.json", s.routePath(command.Source.StartOperationID))
		s.edge("command_parent", base+"persistent-checkpoints/"+id+".suspended.json", base+"persistent-checkpoints/"+id+".suspend-intent.json")
		m := result.Manifest
		abort, aborted := aborts.forCheckpoint(m.CheckpointID)
		_, historical := collected[m.CheckpointID]
		if aborted && (historical || cleaned.collected(m.CheckpointID)) {
			// An abort fences an unclaimed retained checkpoint; only the
			// owner's completed checkpoint delete may collect it after.
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointAbortOwnership, Path: base + "checkpoint-artifacts/" + m.CheckpointID + ".ownership.json"}
		}
		if collection, ok := collected[m.CheckpointID]; ok {
			if snapshotHash(collection.Command.Target) != snapshotHash(result) {
				return inventoryFailure("collected target differs")
			}
			s.edge("manifest_parent", base+"checkpoint-artifacts/"+m.CheckpointID+".collected.json", base+"persistent-checkpoints/"+id+".suspended.json")
			// A version 2 collection's retired ownership must still name only
			// exact retirement receipts; version 1 history is unchanged.
			if collection.Command.Version == 2 {
				if e := history.bindOwnership(base, m, collection.Collection.Ownership, resumes, s, true); e != nil {
					return e
				}
			}
			continue
		}
		if cleaned.collected(m.CheckpointID) {
			if e := s.bindOrdinaryCleanupCheckpoint(owner, cleaned, id, result, suspended, ordinary); e != nil {
				return e
			}
			continue
		}
		if checkpointDeleted.collected(m.CheckpointID) {
			// Collected by the completed checkpoint delete, with the reader
			// its command assigns this pin; an aborted pin carries exactly
			// the owner's bound abort.
			var fenced *CheckpointAbortResult
			if aborted {
				fenced = &abort
			}
			if e := s.bindCheckpointDeletionPin(owner, checkpointDeleted, id, result, fenced, resumes, resumed, exited); e != nil {
				return e
			}
			continue
		}
		manifestPath := base + "checkpoint-artifacts/" + m.CheckpointID + "/manifest.json"
		var stored checkpoint.Manifest
		if e := s.consume(manifestPath, "manifest", owner.OwnerOperationID, &stored); e != nil {
			return e
		}
		if !stored.Equal(m) {
			return inventoryFailure("manifest differs")
		}
		s.files[manifestPath].node.Manifest = &stored
		provenancePath := base + "checkpoint-artifacts/" + m.CheckpointID + ".provenance.json"
		provenance := s.files[provenancePath]
		if provenance == nil {
			return inventoryFailure("missing publication provenance")
		}
		var published [5]checkpoint.PublicationObject
		for i, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName, "manifest.json"} {
			file := s.files[base+"checkpoint-artifacts/"+m.CheckpointID+"/"+name]
			if file == nil {
				return inventoryFailure("publication file missing")
			}
			published[i] = inventoryPublicationObject(file.stat)
		}
		directory := s.dirs[base+"checkpoint-artifacts/"+m.CheckpointID]
		observedDirectory := checkpoint.PublicationObject{Device: directory.Identity.Device, Inode: directory.Identity.Inode, Mode: unix.S_IFDIR | directory.Mode, UID: directory.UID, GID: directory.GID}
		if e := checkpoint.ValidatePublicationSnapshot(provenance.raw, m, observedDirectory, published); e != nil {
			return inventoryFailure("publication provenance differs")
		}
		if e := s.consume(provenancePath, "ownership", owner.OwnerOperationID, nil); e != nil {
			return e
		}

		s.edge("manifest_parent", manifestPath, base+"persistent-checkpoints/"+id+".suspended.json")
		var ownership checkpoint.Ownership
		if e := s.consume(base+"checkpoint-artifacts/"+m.CheckpointID+".ownership.json", "ownership", owner.OwnerOperationID, &ownership); e != nil {
			return e
		}
		if !ownership.ValidFor(m) || ownership.SourceExit == nil || *ownership.SourceExit != result.SourceExit {
			return inventoryFailure("checkpoint ownership")
		}
		memory, state := m.Artifacts.Memory, m.Artifacts.State
		if aborted {
			// The fenced checkpoint: published memory and state are the
			// bytes the abort observed, never repaired or adopted.
			if memory, state, e = s.bindCheckpointAbort(base, m, ownership, abort, provenance.raw); e != nil {
				return e
			}
		}
		if e := history.bindOwnership(base, m, ownership, resumes, s, false); e != nil {
			return e
		}

		if handled, e := ordinary.bindOwnership(base, m, ownership, s); e != nil {
			return e
		} else if handled {
			// The claimant launched and was terminally recovered: its
			// ownership remains the exact pre-launch resume_claimed record.
		} else if ownership.Resume != nil {
			resume, ok := resumes[ownership.Resume.OperationID]
			if !ok || *ownership.Resume != resume.ResumeIdentity() || ownership.Runtime == nil || *ownership.Runtime != resumed[ownership.Resume.OperationID].Runtime {
				return inventoryFailure("unsupported or incomplete checkpoint consumer")
			}
			if ownership.ResumeExit != nil {
				exit, ok := exited[ownership.Resume.OperationID]
				if !ok || exit != *ownership.ResumeExit {
					return inventoryFailure("checkpoint consumer exit differs")
				}
			}
		}
		retained := map[string]checkpoint.Artifact{checkpoint.RootFileName: m.Artifacts.Root, checkpoint.DataFileName: m.Artifacts.Data, checkpoint.MemoryFileName: memory, checkpoint.StateFileName: state}
		for name, artifact := range map[string]checkpoint.Artifact{checkpoint.RootFileName: m.Artifacts.Root, checkpoint.DataFileName: m.Artifacts.Data, checkpoint.MemoryFileName: m.Artifacts.Memory, checkpoint.StateFileName: m.Artifacts.State} {
			if e := s.payload(base+"checkpoint-artifacts/"+m.CheckpointID+"/"+name, owner.OwnerOperationID, "artifact", retained[name], 0, 0600); e != nil {
				return e
			}
			// A capture copy is never the damaged published inode: it
			// must equal the manifest.
			capture := base + "checkpoint-captures/" + m.CheckpointID + "/" + name
			if s.files[capture] != nil {
				if e := s.payload(capture, owner.OwnerOperationID, "artifact", artifact, 0, 0600); e != nil {
					return e
				}
			}
		}
	}
	if checkpointDeleted != nil {
		if e := s.bindCheckpointDeletionPlans(q, owner, checkpointDeleted, suspended, resumed); e != nil {
			return e
		}
	}
	if e := history.complete(resumes, resumed); e != nil {
		return e
	}
	if e := ordinary.complete(); e != nil {
		return e
	}
	for id, command := range resumes {
		if _, retired := history.retired[id]; retired {
			manifestPath := base + "checkpoint-artifacts/" + command.Manifest.CheckpointID + "/manifest.json"
			if _, ok := collected[command.Manifest.CheckpointID]; ok {
				manifestPath = base + "checkpoint-artifacts/" + command.Manifest.CheckpointID + ".collected.json"
			}
			s.edge("manifest_parent", base+"persistent-checkpoints/"+id+".resume-intent.json", manifestPath)
			continue
		}
		if _, terminal := ordinary.terminals[id]; terminal {
			// Launched, never acknowledged: bound to the recovery command's
			// exact preparation and launch by inspectOrdinaryResumes.
			manifestPath := base + "checkpoint-artifacts/" + command.Manifest.CheckpointID + "/manifest.json"
			if cleaned.collected(command.Manifest.CheckpointID) {
				manifestPath = base + "checkpoint-artifacts/" + command.Manifest.CheckpointID + ".ordinary-collected.json"
			}
			s.edge("manifest_parent", base+"persistent-checkpoints/"+id+".resume-intent.json", manifestPath)
			continue
		}
		if !inventoryRuntimeMatches(resumed[id].Runtime, prepared[id], launched[id]) {
			return inventoryFailure("resume runtime identity")
		}
		manifestPath := base + "checkpoint-artifacts/" + command.Manifest.CheckpointID + "/manifest.json"
		if _, ok := collected[command.Manifest.CheckpointID]; ok || cleaned.collected(command.Manifest.CheckpointID) || checkpointDeleted.collected(command.Manifest.CheckpointID) {
			manifestPath = base + "checkpoint-artifacts/" + command.Manifest.CheckpointID + ".collected.json"
		}
		s.edge("manifest_parent", base+"persistent-checkpoints/"+id+".resume-intent.json", manifestPath)
		s.edge("command_parent", base+"persistent-checkpoints/"+id+".resumed.json", base+"persistent-checkpoints/"+id+".resume-intent.json")
		if retiredResumes[id] || cleaned.removed(id) || checkpointDeleted.removed(id) {
			continue
		}
		jail := base + "persistent-disks/" + id + "/jails/firecracker/" + id + "/root/"
		for name, artifact := range map[string]checkpoint.Artifact{"checkpoint-memory.bin": command.Manifest.Artifacts.Memory, "checkpoint-state.bin": command.Manifest.Artifacts.State} {
			if e := s.payload(jail+name, owner.OwnerOperationID, "backing", artifact, 0, 0444); e != nil {
				return e
			}
		}
	}
	warmStop, e := s.teardownWarmStop(owner, checkpointDeleted, resumed, exited)
	if e != nil {
		return e
	}
	for id, exit := range exited {
		result, ok := resumed[id]
		if !ok || exit.Runtime != result.Runtime || exit.ExitedAt.Before(result.CompletedAt) {
			return inventoryFailure("orphan or foreign resume exit")
		}
		successors := 0
		for sid, successor := range suspended {
			if successor.Command.Source.StartOperationID == id {
				if successor.SourceExit != exit {
					return inventoryFailure("successor resume exit differs")
				}
				successors++
				s.edge("command_parent", base+"persistent-checkpoints/"+id+".resume-exited.json", base+"persistent-checkpoints/"+sid+".suspended.json")
			}
		}
		if warmStop != nil && warmStop.OperationID == id {
			successors++
		}
		if successors != 1 {
			return inventoryFailure("resume exit missing exact successor")
		}
	}
	shutdownStops := stops
	if warmStop != nil {
		shutdownStops = maps.Clone(stops)
		if _, duplicate := stops[warmStop.OperationID]; duplicate {
			return inventoryFailure("ambiguous warm stop")
		}
		shutdownStops[warmStop.OperationID] = *warmStop
	}
	if e := s.inspectShutdownHistory(owner, shutdownStops); e != nil {
		return e
	}
	if e := s.inspectPersistentRecovery(owner, routes, intents, starts, stops, prepared, launched); e != nil {
		return e
	}
	if e := s.inspectExecRetirement(q, owner); e != nil {
		return e
	}
	// The checkpoint-network journal (CKP-06 N2) binds the stage-shaped
	// pool sets of completed restricted warm resumes, and (CKP-106) the
	// partial journal and released set of a resume closed by its bound
	// retirement or ordinary terminal receipt.
	journal, e := s.inspectCheckpointNetwork(owner, resumes, resumed, inventoryResumeClosures(owner, history.retired, ordinary.terminals))
	if e != nil {
		return e
	}
	if e := s.inspectRetainedNetworkJournal(owner, prepared, routes, journal); e != nil {
		return e
	}
	if e := s.inspectRuntimeContext(q, owner, prepared, launched); e != nil {
		return e
	}
	if e := s.inspectGuestExec(owner, prepared, routes); e != nil {
		return e
	}
	if e := s.inspectGuestFiles(owner, prepared, routes); e != nil {
		return e
	}
	return s.inspectGuestExecJobs(owner, prepared, routes)
}
func (s *recoveryInventorySnapshot) payload(name, owner, kind string, want checkpoint.Artifact, uid, mode uint32) error {
	f := s.files[name]
	if f == nil || f.used || f.node.Size != want.Bytes || f.node.ContentSHA256 != want.SHA256 || f.node.UID != uid || f.node.Mode != mode {
		return inventoryFailure("artifact identity")
	}
	f.used = true
	f.node.Kind = kind
	f.node.OwnerOperationID = owner
	return nil
}

func inventorySameStat(a, b unix.Stat_t) bool {
	a.Atim = unix.Timespec{}
	b.Atim = unix.Timespec{}
	return a == b
}

func inventoryRuntimeMatches(r checkpoint.RuntimeIdentity, p PersistentOwnership, l LaunchedOwnership) bool {
	return p.Validate() == nil && l.Validate(p) == nil && r.OperationID == p.OperationID && r.CommandSHA256 == p.CommandSHA256 && r.HostBootID == p.BootID && r.PID == l.Process.PID && r.StartTicks == l.Process.StartTicks && r.CgroupDevice == p.Cgroup.Device && r.CgroupInode == p.Cgroup.Inode
}
func (s *recoveryInventorySnapshot) edge(kind, from, to string) {
	s.edges = append(s.edges, RecoveryGraphEdge{Kind: kind, From: from, To: to})
}

func inventoryPublicationObject(st unix.Stat_t) checkpoint.PublicationObject {
	return checkpoint.PublicationObject{Device: uint64(st.Dev), Inode: st.Ino, Bytes: st.Size, Mode: st.Mode, UID: st.Uid, GID: st.Gid, Links: uint64(st.Nlink)}
}
func (s *recoveryInventorySnapshot) pinnedArtifact(name, owner string, pin Artifact, mode, uid, gid uint32) error {
	file := s.files[name]
	if file == nil || file.used || file.node.Size <= 0 || file.node.ContentSHA256 != pin.SHA256 || file.node.Mode != mode || file.node.UID != uid || file.node.GID != gid {
		return inventoryFailure("pinned runtime artifact differs")
	}
	file.used = true
	file.node.Kind = "artifact"
	file.node.OwnerOperationID = owner
	return nil
}

// Revalidation is bounded by the captured entry count and does not rehash disk
// payloads. Held directory locks exclude ordinary writers; Linux inode identity,
// size, link count, ctime and mtime reject writes/renames during readiness.
func (s *recoveryInventorySnapshot) revalidateMetadata(ctx context.Context) error {
	check := func(name string, want unix.Stat_t) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		fd, e := openOwnershipPath(name, unix.O_PATH)
		if e != nil {
			return ErrRecoveryRequired
		}
		var got unix.Stat_t
		e = unix.Fstat(fd, &got)
		unix.Close(fd)
		if e != nil || !inventorySameStat(want, got) {
			return ErrRecoveryRequired
		}
		return nil
	}
	for name, st := range s.directoryStats {
		if e := check(name, st); e != nil {
			return e
		}
	}
	for name, file := range s.files {
		if e := check(path.Join(s.root, name), file.stat); e != nil {
			return e
		}
	}
	for name, object := range s.special {
		if e := check(path.Join(s.root, name), object.stat); e != nil {
			return e
		}
	}
	return nil
}
