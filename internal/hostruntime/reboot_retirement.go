package hostruntime

// These DTOs validate bounded descriptions only. They do not authenticate a
// node, inspect a filesystem, fence execution, or authorize accounting release.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

const (
	MaxRebootGraphNodes    = 16384
	MaxRebootGraphEdges    = 16384
	MaxRebootContractBytes = 8 << 20
)

func rebootGenerationValid(g HostGeneration) bool {
	return g.valid() && utf8.ValidString(g.Kernel) && utf8.ValidString(g.Architecture)
}

func rebootHash(domain string, value any) string {
	b, err := json.Marshal(value)
	if err != nil || len(b) > MaxRebootContractBytes {
		return ""
	}
	sum := sha256.Sum256(append([]byte("agents-cloud/reboot/"+domain+"/v1\x00"), b...))
	return hex.EncodeToString(sum[:])
}
func rebootPath(s string, absolute bool) bool {
	if s == "" || !utf8.ValidString(s) || len(s) > 4096 || path.Clean(s) != s || strings.Contains(s, "\\") || strings.ContainsRune(s, 0) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return false
	}
	if absolute {
		return strings.HasPrefix(s, "/") && s != "/"
	}
	return s != "." && s != ".." && !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "../")
}

// RecoveryRootComponent is an observed directory, not a path-based authority.
type RecoveryRootComponent struct {
	Path     string         `json:"path"`
	Identity ObjectIdentity `json:"identity"`
	UID      uint32         `json:"uid"`
	GID      uint32         `json:"gid"`
	Mode     uint32         `json:"mode"`
}

func (c RecoveryRootComponent) valid() bool {
	return rebootPath(c.Path, true) && c.Identity.Valid() && c.UID == 0 && c.Mode <= 07777 && c.Mode&0022 == 0 && c.Mode&0700 == 0700 && c.Mode&07000 == 0
}

type RecoveryRootDescriptor struct {
	Version       int                   `json:"version"`
	AllowedParent RecoveryRootComponent `json:"allowed_parent"`
	// Components contain every directory below AllowedParent through the root.
	Components     []RecoveryRootComponent `json:"components"`
	FilesystemType int64                   `json:"filesystem_type"`
}

func (r RecoveryRootDescriptor) Valid() bool {
	if r.Version != 1 || !r.AllowedParent.valid() || len(r.Components) == 0 || len(r.Components) > 32 || r.FilesystemType == 0 {
		return false
	}
	previous := r.AllowedParent
	seen := map[ObjectIdentity]bool{previous.Identity: true}
	for _, c := range r.Components {
		if !c.valid() || path.Dir(c.Path) != previous.Path || c.Identity.Device != r.AllowedParent.Identity.Device || seen[c.Identity] {
			return false
		}
		seen[c.Identity] = true
		previous = c
	}
	return true
}
func (r RecoveryRootDescriptor) SHA256() string {
	if !r.Valid() {
		return ""
	}
	return rebootHash("root", r)
}

// RecoveryGraphNode retains the exact record hash separately from a manifest's
// semantic digest. Mutable disks have observed hashes, not invented publication
// provenance. Actual ownership and complete journal inventory require inspection.
type RecoveryFleetRoute fleetEntry

type RecoveryGraphNode struct {
	Route            *RecoveryFleetRoute  `json:"route,omitempty"`
	Kind             string               `json:"kind"`
	OwnerOperationID string               `json:"owner_operation_id"`
	Path             string               `json:"path"`
	Identity         ObjectIdentity       `json:"identity"`
	UID              uint32               `json:"uid"`
	GID              uint32               `json:"gid"`
	Mode             uint32               `json:"mode"`
	Links            uint64               `json:"links"`
	Size             int64                `json:"size"`
	ContentSHA256    string               `json:"content_sha256"`
	Manifest         *checkpoint.Manifest `json:"manifest,omitempty"`
	// Transition is the version 3 typed binding of a cross-generation
	// transition record (design §4.6). Versions 1 and 2 never carry it.
	Transition *RecoveryTransitionBinding `json:"transition,omitempty"`
	// Node-held artifact bindings (CKP-06 S1, reboot_node_held.go).
	Snapshot       *RecoverySnapshotBinding       `json:"snapshot,omitempty"`
	SnapshotExport *RecoverySnapshotExportBinding `json:"snapshot_export,omitempty"`
	ImportAbort    *RecoveryImportAbortBinding    `json:"import_abort,omitempty"`
	// Restore is the owner-bound restore binding of a restored or imported
	// owner's restore.json (CKP-06 R1, reboot_restore.go).
	Restore *RecoveryRestoreBinding `json:"restore,omitempty"`
}

func (n RecoveryGraphNode) key() string {
	return n.Kind + "\x00" + n.OwnerOperationID + "\x00" + n.Path
}
func (n RecoveryGraphNode) valid() bool {
	if (n.Kind == "fleet") != (n.Route != nil) {
		return false
	}
	switch n.Kind {
	case "qualification-provenance", "qualification-network", "qualification", "base", "fleet", "route-copy", "ownership", "intent", "result", "manifest", "backing", "collection", "cold", "transfer", "network", "disk", "artifact", "quarantine", recoverySnapshotKind, recoverySnapshotExportKind, recoveryImportAbortKind:
	default:
		return false
	}
	if (n.Kind == "qualification-provenance") != strings.HasPrefix(n.Path, qualificationProvenanceDirectory+"/") || !nodeHeldNodeValid(n) || !restoreNodeValid(n) {
		return false
	}
	if n.Kind == "qualification-provenance" && (n.OwnerOperationID != "" || !qualificationProvenanceNodeValid(n)) {
		return false
	}
	if (n.Kind != "base" && n.Kind != "qualification" && n.Kind != "qualification-network" && n.Kind != "qualification-provenance" && !nodeHeldKind(n.Kind) && !operationPattern.MatchString(n.OwnerOperationID)) || (n.Kind == "qualification" && (n.OwnerOperationID != "" || !qualificationRecordPath(n.Path))) || (n.Kind == "base" && (n.OwnerOperationID != "" || n.Path != "runtime-base-profile.json")) || (n.Kind == "qualification-network" && (n.OwnerOperationID != "" || !qualificationPoolRecordPath(n.Path))) || !rebootPath(n.Path, false) || !n.Identity.Valid() || n.Mode > 0777 || n.Mode&0022 != 0 || n.Links != 1 || n.Size < 0 || n.Size > 1<<50 || !digestPattern.MatchString(n.ContentSHA256) {
		return false
	}
	if n.Kind == "manifest" || (n.Kind == "collection" && n.Manifest != nil) {
		return n.Manifest != nil && n.Manifest.Valid() && n.Manifest.Source.DiskOwnerOperationID == n.OwnerOperationID
	}
	return n.Manifest == nil
}

type RecoveryGraphEdge struct {
	Kind string `json:"kind"`
	From string `json:"from"` // node relative path
	To   string `json:"to"`
}

func (e RecoveryGraphEdge) key() string { return e.Kind + "\x00" + e.From + "\x00" + e.To }
func (e RecoveryGraphEdge) valid() bool {
	switch e.Kind {
	case "command_parent", "manifest_parent", "backing", "writable_disk", "mapped_memory", "reservation":
	default:
		return false
	}
	return rebootPath(e.From, false) && rebootPath(e.To, false) && e.From != e.To
}

// RecoveryOwnerProfile reproduces fleet.manager's exact derivation; it does
// not grant permission to instantiate that manager or create its workspace.
type RecoveryOwnerProfile struct {
	Directory            RecoveryRootComponent `json:"directory"`
	ProjectID            string                `json:"project_id"`
	MachineID            string                `json:"machine_id"`
	OwnerOperationID     string                `json:"owner_operation_id"`
	RuntimeUID           uint32                `json:"runtime_uid"`
	RuntimeGID           uint32                `json:"runtime_gid"`
	NetworkMode          string                `json:"network_mode"`
	RuntimeProfile       *runtimeprofile.Shape `json:"runtime_profile,omitempty"`
	RuntimeProfileSHA256 string                `json:"runtime_profile_sha256,omitempty"`
	ProfileSHA256        string                `json:"profile_sha256"`
	RouteSHA256          string                `json:"route_sha256"`
}

func (o RecoveryOwnerProfile) derived(base Profile, limits FleetLimits) (Profile, bool) {
	if !operationPattern.MatchString(o.ProjectID) || !operationPattern.MatchString(o.MachineID) || !operationPattern.MatchString(o.OwnerOperationID) || !validRuntimeProfile(o.RuntimeProfile, o.RuntimeProfileSHA256) ||
		o.RuntimeUID < limits.UIDBase || o.RuntimeUID >= limits.UIDBase+1024 || o.RuntimeGID != limits.GIDBase+(o.RuntimeUID-limits.UIDBase) ||
		(o.NetworkMode != "isolated_no_nic" && o.NetworkMode != "restricted_ipv4_egress") || !digestPattern.MatchString(o.RouteSHA256) {
		return Profile{}, false
	}
	p := base
	p.Workspace = path.Join(base.Workspace, "fleet", o.OwnerOperationID)
	p.UID = o.RuntimeUID
	p.GID = o.RuntimeGID
	p.RuntimeProfile = cloneRuntimeProfile(o.RuntimeProfile)
	p.RuntimeProfileSHA256 = o.RuntimeProfileSHA256
	p.PersistentNetworkMode = o.NetworkMode
	return p, profileHash(p) == o.ProfileSHA256
}
func rebootProfileValid(p Profile) bool {
	if p.Version != 1 || !rebootPath(p.Workspace, true) || p.UID == 0 || p.GID == 0 || !validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) || len(p.PreviewPorts) > 64 ||
		(p.CgroupRoot != "" && !rebootPath(p.CgroupRoot, true)) || (p.PersistentNetworkMode != "" && p.PersistentNetworkMode != "isolated_no_nic" && p.PersistentNetworkMode != "restricted_ipv4_egress") {
		return false
	}
	for _, a := range []Artifact{p.Firecracker, p.Jailer, p.Kernel, p.RootFS, p.DataDisk} {
		if !rebootPath(a.Path, true) || !digestPattern.MatchString(a.SHA256) {
			return false
		}
	}
	if p.Initrd != nil && (!rebootPath(p.Initrd.Path, true) || !digestPattern.MatchString(p.Initrd.SHA256)) {
		return false
	}
	return true
}

type RecoveryGraph struct {
	RuntimeContexts         []RecoveryRuntimeContext `json:"runtime_contexts,omitempty"`
	GenerationWorkspaceRole string                   `json:"generation_workspace_role,omitempty"`
	QualifiedGeneration     *HostGeneration          `json:"qualified_generation,omitempty"`
	// QualifiedGenerations replaces QualifiedGeneration in version 3: the
	// complete old-boot lane generation set, canonical by digest.
	QualifiedGenerations []HostGeneration `json:"qualified_generations,omitempty"`
	// UndeliveredTransitions are the version 3 control-plane claims of
	// admitted, never execution-authorized transition attempts.
	UndeliveredTransitions   []RecoveryUndeliveredTransition `json:"undelivered_transitions,omitempty"`
	FleetProfileSHA256       string                          `json:"fleet_profile_sha256,omitempty"`
	QualificationDirectories []RecoveryRootComponent         `json:"qualification_directories,omitempty"`
	NetworkDirectory         *RecoveryRootComponent          `json:"network_directory,omitempty"`
	FleetDirectory           RecoveryRootComponent           `json:"fleet_directory"`
	FleetProfile             Profile                         `json:"fleet_profile"`
	FleetLimits              FleetLimits                     `json:"fleet_limits"`
	Owners                   []RecoveryOwnerProfile          `json:"owners"`
	Version                  int                             `json:"version"`
	RootDescriptorSHA256     string                          `json:"root_descriptor_sha256"`
	OldProfileSHA256         string                          `json:"old_profile_sha256,omitempty"`
	Nodes                    []RecoveryGraphNode             `json:"nodes"`
	Edges                    []RecoveryGraphEdge             `json:"edges"`
}

// Valid accepts versions 1 and 2 only.
func (g RecoveryGraph) Valid() bool {
	// Step 2 gate (design §7): a well-formed version 3 graph is refused.
	return g.wellFormed() && g.Version != RebootRegistrationVersion3
}

// wellFormed is the complete structural rule of every graph version. It is
// never acceptance on its own: Valid adds the version gate.
func (g RecoveryGraph) wellFormed() bool {
	if !g.FleetDirectory.valid() || g.FleetDirectory.Path != path.Join(g.FleetProfile.Workspace, "fleet") || !rebootProfileValid(g.FleetProfile) || !g.FleetLimits.Valid() || profileHash(g.FleetProfile) != g.baseProfileHash() || len(g.Owners) == 0 || len(g.Owners) > 1024 || !g.validGenerationRole() || !digestPattern.MatchString(g.RootDescriptorSHA256) || !digestPattern.MatchString(g.baseProfileHash()) || len(g.Nodes) == 0 || len(g.Nodes) > MaxRebootGraphNodes || len(g.Edges) > MaxRebootGraphEdges {
		return false
	}
	owners := map[string]RecoveryOwnerProfile{}
	uids := map[uint32]bool{}
	directories := map[ObjectIdentity]bool{g.FleetDirectory.Identity: true}
	if n := g.NetworkDirectory; n != nil {
		if !n.valid() || n.Path != path.Join(g.FleetProfile.Workspace, "persistent-network") || n.Mode != 0700 || n.GID != g.FleetDirectory.GID || n.Identity.Device != g.FleetDirectory.Identity.Device || directories[n.Identity] {
			return false
		}
		directories[n.Identity] = true
	}
	if len(g.QualificationDirectories) != 0 && len(g.QualificationDirectories) != 3 {
		return false
	}
	for i, directory := range g.QualificationDirectories {
		if !directory.valid() || directory.Mode != 0700 || directory.Path != path.Join(g.FleetProfile.Workspace, qualificationDirectoryNames[i]) || directory.Identity.Device != g.FleetDirectory.Identity.Device || directories[directory.Identity] {
			return false
		}
		directories[directory.Identity] = true
	}
	lastOwner := ""
	for _, owner := range g.Owners {
		if _, ok := owner.derived(g.FleetProfile, g.FleetLimits); !ok || !owner.Directory.valid() || owner.Directory.Path != path.Join(g.FleetDirectory.Path, owner.OwnerOperationID) || owner.Directory.Identity.Device != g.FleetDirectory.Identity.Device || directories[owner.Directory.Identity] || owner.OwnerOperationID <= lastOwner || uids[owner.RuntimeUID] {
			return false
		}
		directories[owner.Directory.Identity] = true
		owners[owner.OwnerOperationID] = owner
		uids[owner.RuntimeUID] = true
		lastOwner = owner.OwnerOperationID
	}
	routes := map[string]bool{}
	routeOwners := map[string]string{}
	sharedPool := map[string]bool{}
	members := map[string]bool{}
	for _, m := range g.QualifiedGenerations {
		members[m.hash()] = true
	}
	paths := map[string]bool{}
	objects := map[ObjectIdentity]bool{}
	// Retired routes (docs/fleet-route-retention.md §3.3, R14): the live
	// fleet nodes by path, and every route-copy node, checked after the loop.
	liveRoutes := map[string]RecoveryGraphNode{}
	var routeCopies []RecoveryGraphNode
	last := ""
	for _, n := range g.Nodes {
		if !n.valid() || n.Identity.Device != g.FleetDirectory.Identity.Device || n.key() <= last || paths[n.Path] || objects[n.Identity] || directories[n.Identity] {
			return false
		}
		// A transition binding must name two set members. Versions 1 and 2
		// carry no set (validGenerationRole), so members is empty and no
		// version 1 or 2 node can carry a binding.
		if n.Transition != nil && !n.Transition.valid(members) {
			return false
		}
		if strings.HasPrefix(n.Path, "persistent-network/") && (g.NetworkDirectory == nil || (n.Kind != "network" && n.Kind != "qualification-network")) {
			return false
		}
		if (n.Kind == "qualification" || n.Kind == "qualification-network") && len(g.QualificationDirectories) != 3 {
			return false
		}
		// Match validateQualificationPool on Linux. Fleet nodes sort before
		// qualification records, so this includes retired tenant routes too.
		if n.Kind == "qualification-network" && routeOwners[networkRecordOperation(n)] != "" {
			return false
		}
		if n.Kind == "base" || n.Kind == "qualification" || n.Kind == "qualification-network" || n.Kind == "qualification-provenance" || nodeHeldKind(n.Kind) {
			paths[n.Path] = true
			objects[n.Identity] = true
			last = n.key()
			continue
		}
		owner, ok := owners[n.OwnerOperationID]
		if !ok {
			return false
		}
		if n.Kind == "fleet" {
			route := n.Route
			if route.Version != 1 || !operationPattern.MatchString(route.OperationID) || route.Owner != owner.OwnerOperationID || routeOwners[route.OperationID] != "" ||
				!validRouteNodePath(n.Path, route.Owner, route.OperationID) || route.ProfileSHA256 != g.baseProfileHash() || !digestPattern.MatchString(route.CommandSHA256) ||
				route.RuntimeUID != owner.RuntimeUID || route.RuntimeGID != owner.RuntimeGID || route.NetworkMode != owner.NetworkMode ||
				!sameRuntimeProfile(route.RuntimeProfile, owner.RuntimeProfile) || route.RuntimeProfileSHA256 != owner.RuntimeProfileSHA256 ||
				(route.RestoreManifestSHA256 != "" && !digestPattern.MatchString(route.RestoreManifestSHA256)) {
				return false
			}
			routeOwners[route.OperationID] = route.Owner
			if n.Path == liveRouteNodePath(route.OperationID) {
				liveRoutes[n.Path] = n
			}
			if route.OperationID == owner.OwnerOperationID {
				if n.ContentSHA256 != owner.RouteSHA256 {
					return false
				}
				routes[owner.OwnerOperationID] = true
			}
		} else if n.Kind == "network" {
			// Canonical order puts every fleet route before network records,
			// including routes already moved into an owner's retired set.
			op := networkRecordOperation(n)
			if owner.NetworkMode != "restricted_ipv4_egress" || routeOwners[op] != n.OwnerOperationID {
				return false
			}
			// K8: only a tombstone may follow the route into retirement.
			// T2 has no live route. Check T1's additional copy below.
			if strings.HasPrefix(n.Path, "persistent-network/") {
				if _, ok := liveRoutes[liveRouteNodePath(op)]; !ok {
					return false
				}
				sharedPool[op] = true
			}
		} else if !strings.HasPrefix(n.Path, "fleet/"+n.OwnerOperationID+"/") && !restoreReferenceNode(n) {
			return false
		}
		if n.Kind == "route-copy" {
			if _, ok := retiredRouteNodeOperation(n.Path, n.OwnerOperationID); !ok {
				return false
			}
			routeCopies = append(routeCopies, n)
		}

		derived, _ := owner.derived(g.FleetProfile, g.FleetLimits)
		if n.Manifest != nil && g.Version == 2 && (n.Manifest.Source.NodeGenerationSHA256 != g.QualifiedGeneration.hash() || n.Manifest.Compatibility.HostBootID != g.QualifiedGeneration.BootID) {
			return false
		}
		// Version 3 record-scoped check (B9): the manifest names a set member;
		// every member shares the boot (set validity rule 3).
		if n.Manifest != nil && g.Version == RebootRegistrationVersion3 && (!members[n.Manifest.Source.NodeGenerationSHA256] || n.Manifest.Compatibility.HostBootID != g.QualifiedGenerations[0].BootID) {
			return false
		}
		if n.Manifest != nil && (n.Manifest.Source.ProjectID != owner.ProjectID || n.Manifest.Source.MachineID != owner.MachineID || n.Manifest.Source.ProfileSHA256 != owner.ProfileSHA256 || n.Manifest.Source.NetworkMode != owner.NetworkMode || n.Manifest.Resources != derived.RuntimeShape()) {
			return false
		}
		paths[n.Path] = true
		objects[n.Identity] = true
		last = n.key()
	}
	if len(routes) != len(owners) || !g.qualificationHistoryValid() || !g.undeliveredClaimsBound(owners, paths, routeOwners) || !nodeHeldSetsValid(g.Nodes) || !restoreSetsValid(g.Nodes) {
		return false
	}
	// A route-copy is the T1 midpoint of a retirement: its live twin is the
	// operation's one Route node, of the same owner and content.
	for _, n := range routeCopies {
		op, _ := retiredRouteNodeOperation(n.Path, n.OwnerOperationID)
		twin, ok := liveRoutes[liveRouteNodePath(op)]
		if !ok || sharedPool[op] || twin.Route.Owner != n.OwnerOperationID || twin.ContentSHA256 != n.ContentSHA256 || twin.Size != n.Size {
			return false
		}
	}
	last = ""
	for _, e := range g.Edges {
		if !e.valid() || e.key() <= last || !paths[e.From] || !paths[e.To] {
			return false
		}
		// Qualification provenance (CKP-06 P1) and node-held artifacts (S1)
		// are unbound: no edge may give them, or take from them, a binding.
		if strings.HasPrefix(e.From, qualificationProvenanceDirectory+"/") || strings.HasPrefix(e.To, qualificationProvenanceDirectory+"/") || nodeHeldPath(e.From) || nodeHeldPath(e.To) {
			return false
		}
		last = e.key()
	}
	return g.validRuntimeContexts() && rebootHash("graph", g) != ""
}
func (g RecoveryGraph) SHA256() string {
	if !g.Valid() {
		return ""
	}
	return rebootHash("graph", g)
}

// RecoveryRootRegistration is an unsigned envelope. Its SHA256 is the subject
// of future dedicated authorization; ValidFor is never signature verification.
type RecoveryRootRegistration struct {
	GenerationWorkspaceRole string                 `json:"generation_workspace_role,omitempty"`
	Version                 int                    `json:"version"`
	RegistrationID          string                 `json:"registration_id"`
	NodeID                  string                 `json:"node_id"`
	OldGeneration           HostGeneration         `json:"old_generation"`
	CurrentGeneration       HostGeneration         `json:"current_generation"`
	OldGenerationSHA256     string                 `json:"old_generation_sha256"`
	CurrentGenerationSHA256 string                 `json:"current_generation_sha256"`
	Root                    RecoveryRootDescriptor `json:"root"`
	RootDescriptorSHA256    string                 `json:"root_descriptor_sha256"`
	GraphSHA256             string                 `json:"graph_sha256"`
	IssuedAt                time.Time              `json:"issued_at"`
	ExpiresAt               time.Time              `json:"expires_at"`
	// OldGenerations is the version 3 old-boot generation set (design §4.1):
	// canonical by digest, 2 to 4 members, containing OldGeneration (the
	// anchor). OldGenerationsSHA256 replaces OldGenerationSHA256 in every
	// version 3 scope comparison. Versions 1 and 2 never carry either.
	OldGenerations       []HostGeneration `json:"old_generations,omitempty"`
	OldGenerationsSHA256 string           `json:"old_generations_sha256,omitempty"`
}

// valid accepts versions 1 and 2 only.
func (r RecoveryRootRegistration) valid() bool {
	// Step 2 gate (design §7): a well-formed version 3 registration is refused.
	return r.wellFormed() && r.Version != RebootRegistrationVersion3
}

// versionShapeValid binds the version to its role and generation fields.
// Versions 1 and 2 must not carry a set; version 3 must carry a valid one.
func (r RecoveryRootRegistration) versionShapeValid() bool {
	switch {
	case r.Version == 1 && r.GenerationWorkspaceRole == "", r.Version == 2 && r.GenerationWorkspaceRole == RecoveryQualificationLane:
		return r.OldGenerations == nil && r.OldGenerationsSHA256 == ""
	case r.Version == RebootRegistrationVersion3 && r.GenerationWorkspaceRole == RecoveryQualificationLane:
		return rebootGenerationSetRefusal(r.OldGeneration, r.OldGenerations) == "" && r.OldGenerationsSHA256 == RebootGenerationSetSHA256(r.OldGenerations)
	}
	return false
}

// wellFormed is the complete structural rule of every registration version.
func (r RecoveryRootRegistration) wellFormed() bool {
	if !r.versionShapeValid() || !operationPattern.MatchString(r.RegistrationID) || (len(r.NodeID) == 0 || len(r.NodeID) > 128 || !utf8.ValidString(r.NodeID) || strings.IndexFunc(r.NodeID, unicode.IsControl) >= 0) || !rebootGenerationValid(r.OldGeneration) || !rebootGenerationValid(r.CurrentGeneration) || r.OldGenerationSHA256 != r.OldGeneration.hash() || r.CurrentGenerationSHA256 != r.CurrentGeneration.hash() || r.OldGeneration.BootID == r.CurrentGeneration.BootID || r.OldGeneration.MachineIDHash != r.CurrentGeneration.MachineIDHash || r.OldGeneration.Architecture != r.CurrentGeneration.Architecture || !r.Root.Valid() || r.RootDescriptorSHA256 != r.Root.SHA256() || !digestPattern.MatchString(r.GraphSHA256) || !checkpointTime(r.IssuedAt) || !checkpointTime(r.ExpiresAt) || !r.ExpiresAt.After(r.IssuedAt) || r.ExpiresAt.Sub(r.IssuedAt) > 15*time.Minute {
		return false
	}
	root := r.Root.Components[len(r.Root.Components)-1]
	old, now := r.OldGeneration, r.CurrentGeneration
	if now.WorkspaceFilesystemUUID != "" && root.Identity.Device != now.WorkspaceDevice {
		return false
	}
	return old.workspaceStamp().Matches(old.WorkspaceDevice, root.Identity.Device, now.workspaceStamp()) && (r.Version != 1 || root.Identity.Inode == r.OldGeneration.WorkspaceInode) && r.Root.FilesystemType == r.OldGeneration.FilesystemType
}
func (r RecoveryRootRegistration) ValidFor(g RecoveryGraph) bool {
	return r.valid() && g.Valid() && r.boundTo(g)
}

// boundTo is the registration-graph binding of every version, without the
// version gates of valid and Valid. Callers must check both first.
func (r RecoveryRootRegistration) boundTo(g RecoveryGraph) bool {
	if r.GraphSHA256 != rebootHash("graph", g) || g.RootDescriptorSHA256 != r.RootDescriptorSHA256 || !r.generationGraphMatches(g) || g.FleetProfile.Workspace != r.Root.Components[len(r.Root.Components)-1].Path {
		return false
	}
	root := r.Root.Components[len(r.Root.Components)-1]
	if g.FleetDirectory.Identity.Device != root.Identity.Device {
		return false
	}
	rootObjects := map[ObjectIdentity]bool{r.Root.AllowedParent.Identity: true}
	for _, directory := range r.Root.Components {
		rootObjects[directory.Identity] = true
	}
	if rootObjects[g.FleetDirectory.Identity] {
		return false
	}
	if g.NetworkDirectory != nil && rootObjects[g.NetworkDirectory.Identity] {
		return false
	}
	for _, directory := range g.QualificationDirectories {
		if rootObjects[directory.Identity] {
			return false
		}
	}
	for _, owner := range g.Owners {
		if rootObjects[owner.Directory.Identity] {
			return false
		}
	}
	for _, context := range g.RuntimeContexts {
		for _, d := range context.Directories {
			if rootObjects[d.Identity] {
				return false
			}
		}
		for _, o := range context.Objects {
			if rootObjects[o.Identity] {
				return false
			}
		}
	}
	for _, node := range g.Nodes {
		if rootObjects[node.Identity] {
			return false
		}
	}
	for _, n := range g.Nodes {
		if n.Manifest != nil && (n.Manifest.Source.NodeID != r.NodeID || n.Manifest.Compatibility.HostBootID != r.OldGeneration.BootID) {
			return false
		}
	}
	return !g.hasTeardownOnlyHistory()
}
func (r RecoveryRootRegistration) SHA256() string {
	if !r.valid() {
		return ""
	}
	return rebootHash("registration", r)
}

type RebootRetirementPredecessor struct {
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
}

type RebootRetirementCommand struct {
	Predecessor                  *RebootRetirementPredecessor `json:"predecessor,omitempty"`
	ProjectID                    string                       `json:"project_id"`
	SelectedOwnerIDs             []string                     `json:"selected_owner_ids"`
	SelectedOperationIDs         []string                     `json:"selected_operation_ids"`
	Version                      int                          `json:"version"`
	OperationID                  string                       `json:"operation_id"`
	MachineID                    string                       `json:"machine_id"`
	Registration                 RecoveryRootRegistration     `json:"registration"`
	RegistrationSHA256           string                       `json:"registration_sha256"`
	FenceEpoch                   int64                        `json:"fence_epoch"`
	FenceSHA256                  string                       `json:"fence_sha256"`
	IssuedAt                     time.Time                    `json:"issued_at"`
	ProcessStateLossAcknowledged bool                         `json:"process_state_loss_acknowledged"`
	// UndeliveredOperationIDs (version 3 only) lists, sorted, the selected
	// owners' admitted but never execution-authorized transition operations
	// that the fence closes unrun (design §4.5 step 5). They are never routes.
	UndeliveredOperationIDs []string `json:"undelivered_operation_ids,omitempty"`
}

func (c RebootRetirementCommand) ValidFor(g RecoveryGraph) bool {
	if c.Predecessor != nil && (!operationPattern.MatchString(c.Predecessor.OperationID) || c.Predecessor.OperationID == c.OperationID || !digestPattern.MatchString(c.Predecessor.CommandSHA256)) {
		return false
	}
	if !operationPattern.MatchString(c.ProjectID) || len(c.SelectedOwnerIDs) == 0 || len(c.SelectedOwnerIDs) > len(g.Owners) || len(c.SelectedOperationIDs) == 0 || len(c.SelectedOperationIDs) > len(g.Nodes) || c.Version != c.Registration.Version || !operationPattern.MatchString(c.OperationID) || c.OperationID == c.Registration.RegistrationID || !operationPattern.MatchString(c.MachineID) || !c.Registration.ValidFor(g) || c.RegistrationSHA256 != c.Registration.SHA256() || c.FenceEpoch <= 0 || !digestPattern.MatchString(c.FenceSHA256) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(c.Registration.IssuedAt) || !c.IssuedAt.Before(c.Registration.ExpiresAt) || !c.ProcessStateLossAcknowledged {
		return false
	}
	selected := map[string]bool{}
	last := ""
	for _, id := range c.SelectedOwnerIDs {
		if !operationPattern.MatchString(id) || id <= last {
			return false
		}
		selected[id] = true
		last = id
	}
	found := 0
	for _, owner := range g.Owners {
		if (owner.ProjectID == c.ProjectID && owner.MachineID == c.MachineID) != selected[owner.OwnerOperationID] {
			return false
		}
		if selected[owner.OwnerOperationID] {
			if owner.ProjectID != c.ProjectID || owner.MachineID != c.MachineID {
				return false
			}
			found++
		}
	}
	if found != len(selected) {
		return false
	}
	operations := map[string]bool{}
	for _, n := range g.Nodes {
		if n.OwnerOperationID == c.OperationID || (n.Route != nil && n.Route.OperationID == c.OperationID) {
			return false
		}
		if selected[n.OwnerOperationID] && n.Route != nil {
			operations[n.Route.OperationID] = true
		}
	}
	last = ""
	for _, id := range c.SelectedOperationIDs {
		if !operationPattern.MatchString(id) || id <= last || !operations[id] {
			return false
		}
		last = id
	}
	if len(operations) != len(c.SelectedOperationIDs) {
		return false
	}
	return c.undeliveredOperationsBound(g, selected)
}

// undeliveredOperationsBound: versions 1 and 2 carry none. Version 3 lists
// exactly the graph's undelivered claims of the selected owners, sorted.
func (c RebootRetirementCommand) undeliveredOperationsBound(g RecoveryGraph, selected map[string]bool) bool {
	if c.Version != RebootRegistrationVersion3 {
		return c.UndeliveredOperationIDs == nil
	}
	want := []string{}
	for _, u := range g.UndeliveredTransitions {
		if selected[u.OwnerOperationID] {
			want = append(want, u.OperationID)
		}
	}
	if len(want) != len(c.UndeliveredOperationIDs) {
		return false
	}
	for i, id := range c.UndeliveredOperationIDs {
		if id != want[i] {
			return false
		}
	}
	return true
}

// Supersedes proves the exact predecessor and unchanged retained scope. Only
// current boot identity and registration lifetime may change across authority.
func (c RebootRetirementCommand) Supersedes(prior RebootRetirementCommand, g RecoveryGraph) bool {
	return c.ValidFor(g) && prior.ValidFor(g) && c.Predecessor != nil && c.Predecessor.OperationID == prior.OperationID && c.Predecessor.CommandSHA256 == prior.SHA256For(g) && c.MachineID == prior.MachineID && c.ProjectID == prior.ProjectID && c.FenceEpoch > prior.FenceEpoch && c.Registration.NodeID == prior.Registration.NodeID && c.Registration.OldGenerationSHA256 == prior.Registration.OldGenerationSHA256 && c.Registration.OldGenerationsSHA256 == prior.Registration.OldGenerationsSHA256 && c.Registration.RootDescriptorSHA256 == prior.Registration.RootDescriptorSHA256 && c.Registration.RegistrationID != prior.Registration.RegistrationID && (!c.IssuedAt.Before(prior.Registration.ExpiresAt) || c.Registration.CurrentGeneration.BootID != prior.Registration.CurrentGeneration.BootID)
}

func (c RebootRetirementCommand) SHA256For(g RecoveryGraph) string {
	if !c.ValidFor(g) {
		return ""
	}
	return rebootHash("command", c)
}

// RetirementJournalSHA256For binds the deterministic durable intent schema. It
// proves no write by itself; completion still requires the authenticated node's
// validated result and exact control-plane fence.
func (c RebootRetirementCommand) RetirementJournalSHA256For(g RecoveryGraph) string {
	if !c.ValidFor(g) {
		return ""
	}
	return rebootHash("retirement-intent", struct {
		Version       int                     `json:"version"`
		Command       RebootRetirementCommand `json:"command"`
		CommandSHA256 string                  `json:"command_sha256"`
		GraphSHA256   string                  `json:"graph_sha256"`
	}{1, c, c.SHA256For(g), g.SHA256()})
}

type RebootRetirementResult struct {
	Version                 int            `json:"version"`
	CommandSHA256           string         `json:"command_sha256"`
	RetirementJournalSHA256 string         `json:"retirement_journal_sha256"`
	CurrentGeneration       HostGeneration `json:"current_generation"`
	TerminationBasis        string         `json:"termination_basis"`
	ProcessStateLost        bool           `json:"process_state_lost"`
	CompletedAt             time.Time      `json:"completed_at"`
}

func (r RebootRetirementResult) ValidFor(c RebootRetirementCommand, g RecoveryGraph) bool {
	return c.ValidFor(g) && r.Version == c.Version && r.CommandSHA256 == c.SHA256For(g) && r.RetirementJournalSHA256 == c.RetirementJournalSHA256For(g) && rebootGenerationValid(r.CurrentGeneration) && r.CurrentGeneration.hash() == c.Registration.CurrentGenerationSHA256 && r.TerminationBasis == "authenticated_same_node_boot_transition" && r.ProcessStateLost && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(c.IssuedAt) && r.CompletedAt.Before(c.Registration.ExpiresAt)
}

// DecodeRecoveryGraph accepts only the canonical artifact encoding. The byte
// bound applies before JSON allocation; duplicate keys, alternate ordering and
// unknown fields cannot create a second spelling of an authenticated artifact.
func DecodeRecoveryGraph(reader io.Reader) (RecoveryGraph, error) {
	var graph RecoveryGraph
	raw, err := io.ReadAll(io.LimitReader(reader, MaxRebootContractBytes+1))
	if err != nil {
		return graph, err
	}
	if len(raw) > MaxRebootContractBytes {
		return graph, errors.New("reboot graph exceeds bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&graph); err != nil {
		return RecoveryGraph{}, err
	}
	canonical, err := json.Marshal(graph)
	if err != nil || !bytes.Equal(raw, canonical) || !graph.wellFormed() {
		return RecoveryGraph{}, errors.New("invalid canonical reboot graph")
	}
	// A well-formed version 3 graph is typed-refused; a malformed one (for
	// example a one-member set, version 2's only spelling) is invalid above.
	if graph.Version == RebootRegistrationVersion3 {
		return RecoveryGraph{}, rebootV3Refusal("graph")
	}
	if !graph.Valid() {
		return RecoveryGraph{}, errors.New("invalid canonical reboot graph")
	}
	return graph, nil
}

var qualificationDirectoryNames = []string{"qualification", "qualification/operations", "qualification/runs"}

// The Linux reader checks the claim bytes and helper provenance. Keep the
// observable journal and release constraints when reviewing the graph alone.
func (g RecoveryGraph) qualificationHistoryValid() bool {
	if len(g.QualificationDirectories) == 0 {
		return true
	}
	records := map[string]*RecoveryGraphNode{}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		if n.Kind != "qualification" && n.Kind != "qualification-network" {
			continue
		}
		if n.UID != 0 || n.Mode != 0600 || n.Size < 1 || n.Size > 65536 {
			return false
		}
		if n.Kind == "qualification-network" && (g.NetworkDirectory == nil || n.GID != g.NetworkDirectory.GID) {
			return false
		}
		records[n.Path] = n
	}
	for name, n := range records {
		id, _, _ := strings.Cut(path.Base(name), ".")
		op := "qualification/operations/" + id
		if records[op+".receipt.json"] == nil {
			return false
		}
		if n.Kind != "qualification-network" {
			continue
		}
		pool := "persistent-network/" + id
		active, released := records[pool+".active.json"], records[pool+".released.json"]
		if released == nil || active != nil && (active.Size != released.Size || active.ContentSHA256 != released.ContentSHA256) {
			return false
		}
		// A history prune removes the qualification intent before either pool
		// record and keeps the release until the other claims are gone.
		if records[op+".intent.json"] != nil && (active == nil || records[pool+".intent.json"] == nil) {
			return false
		}
	}
	return true
}

func qualificationRecordPath(name string) bool {
	if path.Dir(name) != "qualification/operations" {
		return false
	}
	base := path.Base(name)
	for _, suffix := range []string{".intent.json", ".receipt.json"} {
		if strings.HasSuffix(base, suffix) && operationPattern.MatchString(strings.TrimSuffix(base, suffix)) {
			return true
		}
	}
	return false
}

// qualificationProvenanceDirectory is the registered-root directory the
// qualification renewal writes its captures and acceptances into
// (qualification_provenance_files.go).
const qualificationProvenanceDirectory = "qualification-provenance"

// Bounds of one qualification provenance record, as its writers enforce them:
// writeQualificationProvenance and AcceptQualificationProvenance.
const (
	qualificationCaptureMaxBytes    = CheckpointPrelaunchMaxBytes
	qualificationAcceptanceMaxBytes = 4096
)

// qualificationProvenanceRecordPath parses
// qualification-provenance/<challenge>.capture.json or
// qualification-provenance/<challenge>.accepted.json.
func qualificationProvenanceRecordPath(name string) (id string, capture bool, ok bool) {
	if path.Dir(name) != qualificationProvenanceDirectory {
		return "", false, false
	}
	base := path.Base(name)
	for _, suffix := range []string{".capture.json", ".accepted.json"} {
		if id = strings.TrimSuffix(base, suffix); strings.HasSuffix(base, suffix) && operationPattern.MatchString(id) {
			return id, suffix == ".capture.json", true
		}
	}
	return "", false, false
}

// qualificationProvenanceNodeValid is the structural rule of a
// qualification-provenance node: a root-owned 0600 record of its writer's
// size. The node is nonselected root context: no edge reaches it, and the
// graph asserts only that these bytes were present (CKP-06 P1). It never
// asserts which binary a helper PID ran.
func qualificationProvenanceNodeValid(n RecoveryGraphNode) bool {
	_, capture, ok := qualificationProvenanceRecordPath(n.Path)
	limit := int64(qualificationAcceptanceMaxBytes)
	if capture {
		limit = qualificationCaptureMaxBytes
	}
	return ok && n.UID == 0 && n.Mode == 0600 && n.Size >= 1 && n.Size <= limit
}

func qualificationPoolRecordPath(name string) bool {
	if path.Dir(name) != "persistent-network" {
		return false
	}
	base := path.Base(name)
	for _, suffix := range []string{".intent.json", ".active.json", ".released.json"} {
		if strings.HasSuffix(base, suffix) && operationPattern.MatchString(strings.TrimSuffix(base, suffix)) {
			return true
		}
	}
	return false
}

// liveRouteNodePath is the live route of operation op.
func liveRouteNodePath(op string) string { return "fleet/" + op + ".json" }

// retiredRouteNodeOperation returns the operation of a retired route path
// fleet/<owner>/retired-routes/<op>.json, which never names an owner route.
func retiredRouteNodeOperation(p, owner string) (string, bool) {
	prefix := "fleet/" + owner + "/" + fleetRetiredRouteFamily + "/"
	if !operationPattern.MatchString(owner) || !strings.HasPrefix(p, prefix) || !strings.HasSuffix(p, ".json") {
		return "", false
	}
	op := strings.TrimSuffix(strings.TrimPrefix(p, prefix), ".json")
	if !operationPattern.MatchString(op) || op == owner {
		return "", false
	}
	return op, true
}

// validRouteNodePath accepts a fleet node at its live path, or at its retired
// path when it is not the owner route (docs/fleet-route-retention.md R14).
func validRouteNodePath(p, owner, op string) bool {
	if p == liveRouteNodePath(op) {
		return true
	}
	retired, ok := retiredRouteNodeOperation(p, owner)
	return ok && retired == op
}

// retainedPoolPhase reports whether phase is a record name a pool writer
// leaves: the ordinary intent, active and released records, and a restore's
// staged and activation-intent records (CKP-06 N1).
func retainedPoolPhase(phase string) bool {
	switch phase {
	case "intent", "staged", "activation-intent", "active", "released":
		return true
	}
	return false
}

// tenantNetworkTombstonePath is the inventory path of owner's tombstone for
// allocation id (tenant_network_retention_linux.go).
func tenantNetworkTombstonePath(owner, id string) string {
	return "fleet/" + owner + "/" + tenantNetworkReleasedFamily + "/" + id + ".json"
}

// networkRecordOperation binds a tenant pool record or its released
// tombstone to the route named by its exact inventory path.
func networkRecordOperation(n RecoveryGraphNode) string {
	name := path.Base(n.Path)
	id, suffix, ok := strings.Cut(name, ".")
	if !ok || !operationPattern.MatchString(id) {
		return ""
	}
	if n.Path == tenantNetworkTombstonePath(n.OwnerOperationID, id) {
		return id
	}
	phase, ext, ok := strings.Cut(suffix, ".")
	if path.Dir(n.Path) == "persistent-network" && ok && ext == "json" && retainedPoolPhase(phase) {
		return id
	}
	return ""
}
