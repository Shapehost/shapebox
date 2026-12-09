package hostruntime

// Typed storage collection after an authenticated reboot retirement. These
// DTOs validate bounded descriptions and recompute every binding the control
// plane and helper both rely on. They inspect no filesystem, observe no
// process, and release no reservation by themselves.
import (
	"context"
	"encoding/json"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

const (
	// MaxRebootCollectionResources bounds files, special objects and directories
	// of the selected owners. The graph bound already limits files; directories
	// are bounded by the same inventory entry bound.
	MaxRebootCollectionResources = MaxRebootGraphNodes
	MaxRebootCollectionRepairs   = 16
	RebootCollectionBasis        = "authenticated_same_node_boot_transition"
	// MaxRebootCollectionResourceBytes bounds the JSON encoding of a
	// collection's Resources (CKP-13). The helper deletes the storage before
	// it publishes the receipt, and every later hop refuses above
	// MaxRebootContractBytes: the helper's result journal
	// (writeRebootJournal), and the control plane's completion request, whose
	// ingress ceiling (httpapi rebootBodyLimit) equals it and also carries the
	// operation envelope. The intent hash alone allowed a receipt of up to
	// about 8 MiB + 2 KiB, which would have been deleted and then stranded.
	// A plan above this bound is therefore not valid, so the helper refuses
	// it before writing its intent and before any deletion. The 64 KiB left
	// below MaxRebootContractBytes holds the rest of the receipt, which has a
	// fixed shape: five digests, two identities, a boot ID, a basis enum, a
	// bool, a timestamp, an int64 and CurrentGeneration. That generation's
	// valid() admits only digests, an architecture of at most 32 bytes, a
	// kernel of at most 512 bytes (at most 3 KiB once JSON-escaped), bounded
	// integers, and an envelope of seven fixed cgroup rows: a few KiB. The
	// remainder covers the completion envelope.
	MaxRebootCollectionResourceBytes = MaxRebootContractBytes - 64<<10
	// MaxRebootCollectionResultBytes bounds the helper's encoded collection
	// receipt on the client. Every valid receipt is below it with tens of KiB
	// to spare; a larger one could not have been journaled by the helper, and
	// the control plane would refuse it.
	MaxRebootCollectionResultBytes = MaxRebootContractBytes
)

// RebootCollectionCheckpointHold is a pre-collection checkpoint storage
// reservation observed by the control plane at admission.
type RebootCollectionCheckpointHold struct {
	CheckpointID string `json:"checkpoint_id"`
	DiskMiB      int64  `json:"disk_mib"`
}

// RebootCollectionCopyHold is an additional resume-copy storage reservation.
type RebootCollectionCopyHold struct {
	ResumeOperationID string `json:"resume_operation_id"`
	CheckpointID      string `json:"checkpoint_id"`
	DiskMiB           int64  `json:"disk_mib"`
}

// RebootCollectionReservations are the exact original holds the collection
// will release once. The control plane recomputes and compares them at
// completion; any drift refuses release and keeps every hold.
type RebootCollectionReservations struct {
	MachineDiskMiB int64                            `json:"machine_disk_mib"`
	Checkpoints    []RebootCollectionCheckpointHold `json:"checkpoints"`
	ResumeCopies   []RebootCollectionCopyHold       `json:"resume_copies"`
}

func (r RebootCollectionReservations) valid() bool {
	if r.MachineDiskMiB <= 0 || r.MachineDiskMiB > 1<<40 || r.Checkpoints == nil || r.ResumeCopies == nil || len(r.Checkpoints) > 1024 || len(r.ResumeCopies) > 4096 {
		return false
	}
	last := ""
	for _, c := range r.Checkpoints {
		if !operationPattern.MatchString(c.CheckpointID) || c.CheckpointID <= last || c.DiskMiB <= 0 || c.DiskMiB > 1<<40 {
			return false
		}
		last = c.CheckpointID
	}
	last = ""
	for _, c := range r.ResumeCopies {
		if !operationPattern.MatchString(c.ResumeOperationID) || !operationPattern.MatchString(c.CheckpointID) || c.ResumeOperationID <= last || c.DiskMiB <= 0 || c.DiskMiB > 1<<40 {
			return false
		}
		last = c.ResumeOperationID
	}
	return true
}

// RebootCleanedOwnerBinding names the exact accepted ordinary source cleanup
// that left a cleaned owner directory on a registered root. The control plane
// deleted that machine and released its reservation when it accepted the
// cleanup, so the directory holds only protected history: no compute, no
// reservation and no retirement. ResultSHA256 is the typed receipt digest the
// control plane accepted; RecordSHA256 is the raw digest of the receipt the
// helper wrote, which the registered graph records at RecordPath.
type RebootCleanedOwnerBinding struct {
	OwnerOperationID   string `json:"owner_operation_id"`
	CleanupOperationID string `json:"cleanup_operation_id"`
	ResultSHA256       string `json:"result_sha256"`
	RecordSHA256       string `json:"record_sha256"`
}

// RebootCleanedOwnerRecordPath is the root-relative path of the completed
// cleanup receipt of owner.
func RebootCleanedOwnerRecordPath(owner, cleanup string) string {
	return "fleet/" + owner + "/" + OrdinaryResumeCleanupFamily + "/" + cleanup + ".completed.json"
}

func (b RebootCleanedOwnerBinding) valid() bool {
	return operationPattern.MatchString(b.OwnerOperationID) && operationPattern.MatchString(b.CleanupOperationID) && b.OwnerOperationID != b.CleanupOperationID && digestPattern.MatchString(b.ResultSHA256) && digestPattern.MatchString(b.RecordSHA256)
}

// RebootCleanedOwnerBound reports whether g registers exactly the bound
// cleanup receipt as an owner-private record of the cleaned owner.
func RebootCleanedOwnerBound(g RecoveryGraph, b RebootCleanedOwnerBinding) bool {
	if !b.valid() {
		return false
	}
	want := RebootCleanedOwnerRecordPath(b.OwnerOperationID, b.CleanupOperationID)
	for _, n := range g.Nodes {
		if n.Path == want {
			return n.Kind == "result" && n.OwnerOperationID == b.OwnerOperationID && n.ContentSHA256 == b.RecordSHA256
		}
	}
	return false
}

// RebootCollectionCommand is immutable project-scoped collection authority.
// Version 1 binds the completed retirement receipt, a fresh confirmed
// registration of the same root and old boot, the exact selected owner
// closure and the exact original reservations. Version 2 collects a cleaned
// ordinary owner: it binds the accepted cleanup (CleanedOwner) instead of a
// retirement, selects only that owner, and binds no reservation, because the
// cleanup already released every hold. It never authorizes execution, restore
// or adoption.
type RebootCollectionCommand struct {
	Version                 int                          `json:"version"`
	OperationID             string                       `json:"operation_id"`
	ProjectID               string                       `json:"project_id"`
	MachineID               string                       `json:"machine_id"`
	RetirementOperationID   string                       `json:"retirement_operation_id"`
	RetirementCommandSHA256 string                       `json:"retirement_command_sha256"`
	RetirementResultSHA256  string                       `json:"retirement_result_sha256"`
	SelectedOwnerIDs        []string                     `json:"selected_owner_ids"`
	SelectedOperationIDs    []string                     `json:"selected_operation_ids"`
	OwnerSubgraphSHA256     string                       `json:"owner_subgraph_sha256"`
	Registration            RecoveryRootRegistration     `json:"registration"`
	RegistrationSHA256      string                       `json:"registration_sha256"`
	Reservations            RebootCollectionReservations `json:"reservations"`
	IssuedAt                time.Time                    `json:"issued_at"`
	StorageLossAcknowledged bool                         `json:"storage_loss_acknowledged"`
	CleanedOwner            *RebootCleanedOwnerBinding   `json:"cleaned_owner,omitempty"`
	// DeletedOwner is the second version 2 variant (CKP-99, CKP-06 D1): a
	// deleted owner, bound to its completed deletion instead of a cleanup.
	// A version 2 command carries exactly one of CleanedOwner and
	// DeletedOwner; versions 1 and 3 never carry it.
	DeletedOwner *RebootDeletedOwnerBinding `json:"deleted_owner,omitempty"`
	// CheckpointDeletedOwner is the third version 2 variant (CKP-102,
	// design docs/design/reboot-checkpoint-deleted-owner.md §5, slice CD2):
	// a checkpoint-deleted owner, bound to its completed checkpoint delete.
	// A version 2 command carries exactly one of the three; versions 1 and 3
	// never carry it.
	CheckpointDeletedOwner *RebootCheckpointDeletedOwnerBinding `json:"checkpoint_deleted_owner,omitempty"`
	// CleanedTransition is the version 3 cleaned-transition variant (design
	// §3 G2, §5.2). Versions 1 and 2 never carry it.
	CleanedTransition *RebootCleanedTransitionBinding `json:"cleaned_transition,omitempty"`
}

// RebootCleanedTransitionBinding names the accepted transition cleanup
// (checkpoint_transition_lifecycle kind cleanup) that deleted and released a
// version 3 cleaned owner. ResultSHA256 is the typed result the control plane
// accepted; RecordSHA256 is the raw digest of the helper's completed record.
// The exact record path is bound by design step 6, not here.
type RebootCleanedTransitionBinding struct {
	OwnerOperationID   string `json:"owner_operation_id"`
	ResumeOperationID  string `json:"resume_operation_id"`
	CleanupOperationID string `json:"cleanup_operation_id"`
	ResultSHA256       string `json:"result_sha256"`
	RecordSHA256       string `json:"record_sha256"`
}

func (b RebootCleanedTransitionBinding) valid() bool {
	return operationPattern.MatchString(b.OwnerOperationID) && operationPattern.MatchString(b.ResumeOperationID) && operationPattern.MatchString(b.CleanupOperationID) && b.OwnerOperationID != b.ResumeOperationID && b.OwnerOperationID != b.CleanupOperationID && b.ResumeOperationID != b.CleanupOperationID && digestPattern.MatchString(b.ResultSHA256) && digestPattern.MatchString(b.RecordSHA256)
}

// RebootRetirementCommandSHA256 is the graph-independent hash of a retirement
// command. A later collection graph may differ (another owner was collected),
// so the retirement command is bound by its own canonical bytes.
func RebootRetirementCommandSHA256(c RebootRetirementCommand) string {
	return rebootHash("command", c)
}

// RebootRetirementResultSHA256 binds the exact accepted retirement receipt.
func RebootRetirementResultSHA256(r RebootRetirementResult) string {
	return rebootHash("retirement-result", r)
}

func collectionSelected(g RecoveryGraph, project, machine string) (map[string]RecoveryOwnerProfile, []string, []string) {
	owners := map[string]RecoveryOwnerProfile{}
	var ownerIDs, operationIDs []string
	for _, o := range g.Owners {
		if o.ProjectID == project && o.MachineID == machine {
			owners[o.OwnerOperationID] = o
			ownerIDs = append(ownerIDs, o.OwnerOperationID)
		}
	}
	for _, n := range g.Nodes {
		if n.Route != nil {
			if _, ok := owners[n.Route.Owner]; ok {
				operationIDs = append(operationIDs, n.Route.OperationID)
			}
		}
	}
	sort.Strings(ownerIDs)
	sort.Strings(operationIDs)
	return owners, ownerIDs, operationIDs
}

// RebootCollectionOwnerSubgraphSHA256 hashes only the selected owners' exact
// profiles, graph nodes, edges and runtime contexts. Equal hashes across the
// retirement graph and a fresh collection graph prove the collected storage is
// byte-for-byte the storage that was retired, even if unrelated owners changed.
// It returns "" when the selection leaves the supported collection scope.
func RebootCollectionOwnerSubgraphSHA256(g RecoveryGraph, project, machine string) string {
	if !g.Valid() {
		return ""
	}
	owners, _, _ := collectionSelected(g, project, machine)
	if len(owners) == 0 {
		return ""
	}
	type subgraph struct {
		Version  int                      `json:"version"`
		Owners   []RecoveryOwnerProfile   `json:"owners"`
		Nodes    []RecoveryGraphNode      `json:"nodes"`
		Edges    []RecoveryGraphEdge      `json:"edges"`
		Contexts []RecoveryRuntimeContext `json:"contexts"`
		Device   uint64                   `json:"device"`
		Fleet    ObjectIdentity           `json:"fleet"`
	}
	s := subgraph{Version: 1, Owners: []RecoveryOwnerProfile{}, Nodes: []RecoveryGraphNode{}, Edges: []RecoveryGraphEdge{}, Contexts: []RecoveryRuntimeContext{}, Device: g.FleetDirectory.Identity.Device, Fleet: g.FleetDirectory.Identity}
	for _, o := range g.Owners {
		if _, ok := owners[o.OwnerOperationID]; ok {
			s.Owners = append(s.Owners, o)
		}
	}
	paths := map[string]bool{}
	for _, n := range g.Nodes {
		if _, ok := owners[n.OwnerOperationID]; !ok {
			continue
		}
		// Only owner-private storage and the owner's fleet routes are
		// collectable. Shared-directory records (persistent-network) and
		// any other context stay held: refuse rather than half-collect.
		if n.Kind == "fleet" {
			// A retired route node moves with its owner directory.
			if !validRouteNodePath(n.Path, n.OwnerOperationID, n.Route.OperationID) {
				return ""
			}
		} else if !strings.HasPrefix(n.Path, "fleet/"+n.OwnerOperationID+"/") {
			return ""
		}
		s.Nodes = append(s.Nodes, n)
		paths[n.Path] = true
	}
	for _, e := range g.Edges {
		// An edge crossing the selection is a surviving reference (shared
		// backing, mapped memory or reservation): the storage stays protected.
		if paths[e.From] != paths[e.To] {
			return ""
		}
		if paths[e.From] {
			s.Edges = append(s.Edges, e)
		}
	}
	for _, c := range g.RuntimeContexts {
		if _, ok := owners[c.OwnerOperationID]; ok {
			s.Contexts = append(s.Contexts, c)
		}
	}
	return rebootHash("collection-owner-subgraph", s)
}

// cleanedEmpty is the only reservation set a cleaned-owner collection may
// bind: the accepted cleanup released every hold.
func (r RebootCollectionReservations) cleanedEmpty() bool {
	return r.MachineDiskMiB == 0 && r.Checkpoints != nil && len(r.Checkpoints) == 0 && r.ResumeCopies != nil && len(r.ResumeCopies) == 0
}

func (c RebootCollectionCommand) ValidFor(g RecoveryGraph) bool {
	if !operationPattern.MatchString(c.OperationID) || !operationPattern.MatchString(c.ProjectID) || !operationPattern.MatchString(c.MachineID) || c.OperationID == c.Registration.RegistrationID || !c.Registration.ValidFor(g) || c.RegistrationSHA256 != c.Registration.SHA256() || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(c.Registration.IssuedAt) || !c.IssuedAt.Before(c.Registration.ExpiresAt) || !c.StorageLossAcknowledged {
		return false
	}
	// A version 3 registration is collected only by a version 3 command, and
	// a version 3 command binds only a version 3 registration.
	if (c.Version == RebootRegistrationVersion3) != (c.Registration.Version == RebootRegistrationVersion3) || (c.Version != RebootRegistrationVersion3 && c.CleanedTransition != nil) || (c.Version != 2 && (c.DeletedOwner != nil || c.CheckpointDeletedOwner != nil)) {
		return false
	}
	switch c.Version {
	case 1:
		if c.CleanedOwner != nil || !operationPattern.MatchString(c.RetirementOperationID) || c.OperationID == c.RetirementOperationID || !digestPattern.MatchString(c.RetirementCommandSHA256) || !digestPattern.MatchString(c.RetirementResultSHA256) || !c.Reservations.valid() {
			return false
		}
	case 2:
		if !c.version2VariantValid(g) {
			return false
		}
	case RebootRegistrationVersion3:
		if !c.version3VariantValid(g) {
			return false
		}
	default:
		return false
	}
	_, owners, operations := collectionSelected(g, c.ProjectID, c.MachineID)
	if len(owners) == 0 || len(owners) != len(c.SelectedOwnerIDs) || len(operations) != len(c.SelectedOperationIDs) {
		return false
	}
	for i := range owners {
		if owners[i] != c.SelectedOwnerIDs[i] {
			return false
		}
	}
	for i := range operations {
		if operations[i] != c.SelectedOperationIDs[i] {
			return false
		}
	}
	for _, n := range g.Nodes {
		if n.OwnerOperationID == c.OperationID || (n.Route != nil && n.Route.OperationID == c.OperationID) {
			return false
		}
	}
	return c.OwnerSubgraphSHA256 != "" && c.OwnerSubgraphSHA256 == RebootCollectionOwnerSubgraphSHA256(g, c.ProjectID, c.MachineID)
}

// version2VariantValid: exactly one of the cleaned-owner, deleted-owner and
// checkpoint-deleted-owner variants, never a retirement, with no hold (each
// authority already released every reservation), selecting only the bound
// owner, and an operation distinct from every operation the variant binds.
func (c RebootCollectionCommand) version2VariantValid(g RecoveryGraph) bool {
	variants := 0
	for _, present := range []bool{c.CleanedOwner != nil, c.DeletedOwner != nil, c.CheckpointDeletedOwner != nil} {
		if present {
			variants++
		}
	}
	if variants != 1 || c.RetirementOperationID != "" || c.RetirementCommandSHA256 != "" || c.RetirementResultSHA256 != "" || !c.Reservations.cleanedEmpty() || len(c.SelectedOwnerIDs) != 1 {
		return false
	}
	if b := c.CleanedOwner; b != nil {
		return c.OperationID != b.CleanupOperationID && c.SelectedOwnerIDs[0] == b.OwnerOperationID && RebootCleanedOwnerBound(g, *b)
	}
	if b := c.CheckpointDeletedOwner; b != nil {
		return c.OperationID != b.CleanupOperationID && c.OperationID != b.StartOperationID && c.OperationID != b.OwnerOperationID && c.OperationID != b.CheckpointID && c.SelectedOwnerIDs[0] == b.OwnerOperationID && RebootCheckpointDeletedOwnerBound(g, *b)
	}
	b := c.DeletedOwner
	return c.OperationID != b.DeleteOperationID && c.OperationID != b.HeadOperationID && c.OperationID != b.OwnerOperationID && c.SelectedOwnerIDs[0] == b.OwnerOperationID && RebootDeletedOwnerBound(g, *b)
}

// version3VariantValid: exactly one of the retirement, cleaned-ordinary and
// cleaned-transition variants, each with the rules of its version 1 or 2
// counterpart (design §5.2).
func (c RebootCollectionCommand) version3VariantValid(g RecoveryGraph) bool {
	retired := c.RetirementOperationID != "" || c.RetirementCommandSHA256 != "" || c.RetirementResultSHA256 != ""
	variants := 0
	for _, present := range []bool{retired, c.CleanedOwner != nil, c.CleanedTransition != nil} {
		if present {
			variants++
		}
	}
	switch {
	case variants != 1:
		return false
	case retired:
		return operationPattern.MatchString(c.RetirementOperationID) && c.OperationID != c.RetirementOperationID && digestPattern.MatchString(c.RetirementCommandSHA256) && digestPattern.MatchString(c.RetirementResultSHA256) && c.Reservations.valid()
	case c.CleanedOwner != nil:
		b := c.CleanedOwner
		return c.Reservations.cleanedEmpty() && c.OperationID != b.CleanupOperationID && len(c.SelectedOwnerIDs) == 1 && c.SelectedOwnerIDs[0] == b.OwnerOperationID && RebootCleanedOwnerBound(g, *b)
	default:
		b := c.CleanedTransition
		return b.valid() && c.Reservations.cleanedEmpty() && c.OperationID != b.CleanupOperationID && c.OperationID != b.ResumeOperationID && len(c.SelectedOwnerIDs) == 1 && c.SelectedOwnerIDs[0] == b.OwnerOperationID
	}
}

func (c RebootCollectionCommand) SHA256For(g RecoveryGraph) string {
	if !c.ValidFor(g) {
		return ""
	}
	return rebootHash("collection-command", c)
}

// MatchesRetirement checks the graph-independent relation to the completed
// retirement receipt: same node, root, old boot and selected owner closure.
func (c RebootCollectionCommand) MatchesRetirement(retirement RebootRetirementCommand, result RebootRetirementResult) bool {
	r, o := c.Registration, retirement.Registration
	if c.Version != 1 || retirement.OperationID != c.RetirementOperationID || RebootRetirementCommandSHA256(retirement) != c.RetirementCommandSHA256 || RebootRetirementResultSHA256(result) != c.RetirementResultSHA256 || result.CommandSHA256 != c.RetirementCommandSHA256 {
		return false
	}
	if retirement.ProjectID != c.ProjectID || retirement.MachineID != c.MachineID || r.NodeID != o.NodeID || r.RootDescriptorSHA256 != o.RootDescriptorSHA256 || r.OldGenerationSHA256 != o.OldGenerationSHA256 || r.OldGenerationsSHA256 != o.OldGenerationsSHA256 || r.Version != o.Version || r.GenerationWorkspaceRole != o.GenerationWorkspaceRole {
		return false
	}
	if len(retirement.SelectedOwnerIDs) != len(c.SelectedOwnerIDs) || len(retirement.SelectedOperationIDs) != len(c.SelectedOperationIDs) {
		return false
	}
	for i := range c.SelectedOwnerIDs {
		if retirement.SelectedOwnerIDs[i] != c.SelectedOwnerIDs[i] {
			return false
		}
	}
	for i := range c.SelectedOperationIDs {
		if retirement.SelectedOperationIDs[i] != c.SelectedOperationIDs[i] {
			return false
		}
	}
	return true
}

// RebootCollectionRepair is an explicit administrator generation. It re-opens
// only an authorization window for the same immutable command; the helper
// continues from its durable journal (or, without an intent, re-inventories
// the exact same graph). It never changes the command or the selection.
type RebootCollectionRepair struct {
	Version       int       `json:"version"`
	OperationID   string    `json:"operation_id"`
	CommandSHA256 string    `json:"command_sha256"`
	Generation    int       `json:"generation"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func (r RebootCollectionRepair) ValidFor(c RebootCollectionCommand, g RecoveryGraph) bool {
	return r.Version == 1 && r.OperationID == c.OperationID && r.CommandSHA256 == c.SHA256For(g) && r.CommandSHA256 != "" && r.Generation >= 1 && r.Generation <= MaxRebootCollectionRepairs && checkpointTime(r.IssuedAt) && checkpointTime(r.ExpiresAt) && r.ExpiresAt.After(r.IssuedAt) && r.ExpiresAt.Sub(r.IssuedAt) <= 15*time.Minute && !r.IssuedAt.Before(c.IssuedAt)
}
func (r RebootCollectionRepair) SHA256() string { return rebootHash("collection-repair", r) }

// RebootCollectionAuthority is the signed grant subject. Generation zero is the
// original admission window; a positive generation names an exact repair.
type RebootCollectionAuthority struct {
	Version       int    `json:"version"`
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
	Generation    int    `json:"generation"`
	RepairSHA256  string `json:"repair_sha256,omitempty"`
}

func (a RebootCollectionAuthority) SHA256() string { return rebootHash("collection-authority", a) }

// RebootCollectionExecution is delivered to the helper. The grant is bound to
// the authority hash, the node, its current generation and the operation.
type RebootCollectionExecution struct {
	Command   RebootCollectionCommand   `json:"command"`
	Graph     RecoveryGraph             `json:"graph"`
	Authority RebootCollectionAuthority `json:"authority"`
	Repair    *RebootCollectionRepair   `json:"repair,omitempty"`
	Grant     executiongrant.Grant      `json:"grant"`
}

func (e RebootCollectionExecution) Valid() bool {
	c, g, a := e.Command, e.Graph, e.Authority
	if !c.ValidFor(g) || a.Version != 1 || a.OperationID != c.OperationID || a.CommandSHA256 != c.SHA256For(g) {
		return false
	}
	if e.Repair == nil {
		return a.Generation == 0 && a.RepairSHA256 == ""
	}
	return e.Repair.ValidFor(c, g) && a.Generation == e.Repair.Generation && a.RepairSHA256 == e.Repair.SHA256()
}

// RebootCollectionResource is one exact object removed by the collection.
// Paths are relative to the registered root. Files bind the inventory content
// hash; directories bind identity and ownership only (their size and times
// change while children are removed).
type RebootCollectionResource struct {
	Path          string         `json:"path"`
	Type          string         `json:"type"`
	Identity      ObjectIdentity `json:"identity"`
	UID           uint32         `json:"uid"`
	GID           uint32         `json:"gid"`
	Mode          uint32         `json:"mode"`
	Links         uint64         `json:"links"`
	Size          int64          `json:"size"`
	ContentSHA256 string         `json:"content_sha256,omitempty"`
	// ModifiedUnixNano pins file/special metadata between the hashed inventory
	// and deletion. It is helper evidence; the CP does not interpret it.
	ModifiedUnixNano int64 `json:"modified_unix_nano,omitempty"`
}

// expectedCollectionObjects derives the exact non-directory objects and the
// required directories from the graph. Directories other than owner and
// runtime-context directories are helper observations constrained by
// validCollectionResources.
func expectedCollectionObjects(g RecoveryGraph, owners map[string]RecoveryOwnerProfile) (map[string]RebootCollectionResource, map[string]RebootCollectionResource, bool) {
	root := g.FleetProfile.Workspace
	objects := map[string]RebootCollectionResource{}
	directories := map[string]RebootCollectionResource{}
	for _, n := range g.Nodes {
		if _, ok := owners[n.OwnerOperationID]; !ok {
			continue
		}
		objects[n.Path] = RebootCollectionResource{Path: n.Path, Type: "file", Identity: n.Identity, UID: n.UID, GID: n.GID, Mode: n.Mode, Links: n.Links, Size: n.Size, ContentSHA256: n.ContentSHA256}
	}
	for _, o := range owners {
		relative := strings.TrimPrefix(o.Directory.Path, root+"/")
		if relative == o.Directory.Path {
			return nil, nil, false
		}
		directories[relative] = RebootCollectionResource{Path: relative, Type: "directory", Identity: o.Directory.Identity, UID: o.Directory.UID, GID: o.Directory.GID, Mode: o.Directory.Mode}
	}
	for _, c := range g.RuntimeContexts {
		if _, ok := owners[c.OwnerOperationID]; !ok {
			continue
		}
		for _, d := range c.Directories {
			relative := strings.TrimPrefix(d.Path, root+"/")
			if relative == d.Path {
				return nil, nil, false
			}
			directories[relative] = RebootCollectionResource{Path: relative, Type: "directory", Identity: d.Identity, UID: d.UID, GID: d.GID, Mode: d.Mode}
		}
		for _, o := range c.Objects {
			objects[o.Path] = RebootCollectionResource{Path: o.Path, Type: "special", Identity: o.Identity, UID: o.UID, GID: o.GID, Mode: o.Mode, Links: o.Links}
		}
	}
	return objects, directories, true
}

func sameCollectionResource(want, got RebootCollectionResource) bool {
	got.ModifiedUnixNano = 0
	if got.Type == "directory" {
		got.Links, got.Size = want.Links, want.Size
	}
	return want == got
}

// validCollectionResources checks that resources are exactly the selected
// owners' registered storage: every registered file and special object, every
// owner/runtime directory, and only additional directories that lie strictly
// under a selected owner directory with protected ownership.
// rebootCollectionResourcesDeliverable reports whether a receipt carrying
// these resources fits every hop after deletion (CKP-13): see
// MaxRebootCollectionResourceBytes.
func rebootCollectionResourcesDeliverable(resources []RebootCollectionResource) bool {
	raw, err := json.Marshal(resources)
	return err == nil && len(raw) <= MaxRebootCollectionResourceBytes
}

func validCollectionResources(c RebootCollectionCommand, g RecoveryGraph, resources []RebootCollectionResource) bool {
	if len(resources) == 0 || len(resources) > MaxRebootCollectionResources || !rebootCollectionResourcesDeliverable(resources) {
		return false
	}
	owners, _, _ := collectionSelected(g, c.ProjectID, c.MachineID)
	objects, directories, ok := expectedCollectionObjects(g, owners)
	if !ok {
		return false
	}
	seenObjects, seenDirectories := 0, 0
	byPath := map[string]RebootCollectionResource{}
	identities := map[ObjectIdentity]bool{}
	last := ""
	for _, r := range resources {
		if !rebootPath(r.Path, false) || r.Path <= last || identities[r.Identity] || !r.Identity.Valid() || r.Identity.Device != g.FleetDirectory.Identity.Device || r.Mode > 07777 {
			return false
		}
		last = r.Path
		identities[r.Identity] = true
		byPath[r.Path] = r
		switch r.Type {
		case "file", "special":
			want, ok := objects[r.Path]
			if !ok || !sameCollectionResource(want, r) {
				return false
			}
			seenObjects++
		case "directory":
			if r.Links != 0 || r.Size != 0 || r.ContentSHA256 != "" || r.ModifiedUnixNano != 0 || r.Mode&0022 != 0 || r.Mode&07000 != 0 {
				return false
			}
			if want, ok := directories[r.Path]; ok {
				if !sameCollectionResource(want, r) {
					return false
				}
				seenDirectories++
				continue
			}
			parts := strings.Split(r.Path, "/")
			if len(parts) < 3 || parts[0] != "fleet" {
				return false
			}
			owner, ok := owners[parts[1]]
			if !ok || (r.UID != 0 && r.UID != owner.RuntimeUID) {
				return false
			}
		default:
			return false
		}
	}
	if seenObjects != len(objects) || seenDirectories != len(directories) {
		return false
	}
	// Every object must hang from a collected directory, except fleet routes
	// and owner directories which hang from the retained fleet directory.
	for _, r := range resources {
		parent := path.Dir(r.Path)
		if parent == "fleet" {
			if r.Type == "directory" {
				if _, ok := owners[path.Base(r.Path)]; !ok {
					return false
				}
			} else if !strings.HasSuffix(r.Path, ".json") {
				return false
			}
			continue
		}
		if p, ok := byPath[parent]; !ok || p.Type != "directory" {
			return false
		}
	}
	return true
}

func collectionRemovedBytes(resources []RebootCollectionResource) int64 {
	var total int64
	for _, r := range resources {
		if r.Type == "file" {
			total += r.Size
		}
	}
	return total
}

// rebootCollectionJournalName recognizes collection records stored next to
// retirement journals. Retirement treats them as opaque; collection validates
// its own records and the exact retirement it extends.
func rebootCollectionJournalName(name string) bool {
	for _, suffix := range []string{".collect-intent.json", ".collect-quarantined.json", ".collect-result.json"} {
		if strings.HasSuffix(name, suffix) && operationPattern.MatchString(strings.TrimSuffix(name, suffix)) {
			return true
		}
	}
	return false
}

func rebootCollectionQuarantineName(operation string) string {
	return ".reboot-collect-" + operation
}

type rebootCollectionIntent struct {
	Version       int                        `json:"version"`
	Command       RebootCollectionCommand    `json:"command"`
	CommandSHA256 string                     `json:"command_sha256"`
	GraphSHA256   string                     `json:"graph_sha256"`
	Quarantine    string                     `json:"quarantine"`
	Resources     []RebootCollectionResource `json:"resources"`
}

func rebootCollectionIntentFor(c RebootCollectionCommand, g RecoveryGraph, resources []RebootCollectionResource) rebootCollectionIntent {
	return rebootCollectionIntent{Version: 1, Command: c, CommandSHA256: c.SHA256For(g), GraphSHA256: g.SHA256(), Quarantine: rebootCollectionQuarantineName(c.OperationID), Resources: resources}
}

type rebootCollectionQuarantined struct {
	Version      int            `json:"version"`
	IntentSHA256 string         `json:"intent_sha256"`
	Quarantine   ObjectIdentity `json:"quarantine"`
}

// RebootCollectionResult is the durable deletion receipt. It is written by the
// helper only after every resource is unlinked and its parents are fsynced.
type RebootCollectionResult struct {
	Version            int                        `json:"version"`
	CommandSHA256      string                     `json:"command_sha256"`
	GraphSHA256        string                     `json:"graph_sha256"`
	IntentSHA256       string                     `json:"intent_sha256"`
	QuarantineIdentity ObjectIdentity             `json:"quarantine_identity"`
	QuarantinedSHA256  string                     `json:"quarantined_sha256"`
	Resources          []RebootCollectionResource `json:"resources"`
	RemovedBytes       int64                      `json:"removed_bytes"`
	OldBootID          string                     `json:"old_boot_id"`
	CurrentGeneration  HostGeneration             `json:"current_generation"`
	TerminationBasis   string                     `json:"termination_basis"`
	RuntimeAbsent      bool                       `json:"runtime_absent"`
	CompletedAt        time.Time                  `json:"completed_at"`
}

func (r RebootCollectionResult) ValidFor(c RebootCollectionCommand, g RecoveryGraph) bool {
	if !c.ValidFor(g) || r.Version != 1 || r.CommandSHA256 != c.SHA256For(g) || r.GraphSHA256 != g.SHA256() || !validCollectionResources(c, g, r.Resources) || r.RemovedBytes != collectionRemovedBytes(r.Resources) || !r.QuarantineIdentity.Valid() || r.QuarantineIdentity.Device != g.FleetDirectory.Identity.Device {
		return false
	}
	intent := rebootHash("collection-intent", rebootCollectionIntentFor(c, g, r.Resources))
	if intent == "" || r.IntentSHA256 != intent || r.QuarantinedSHA256 != rebootHash("collection-quarantined", rebootCollectionQuarantined{1, intent, r.QuarantineIdentity}) {
		return false
	}
	for _, resource := range r.Resources {
		if resource.Identity == r.QuarantineIdentity {
			return false
		}
	}
	old := c.Registration.OldGeneration
	return r.OldBootID == old.BootID && rebootGenerationValid(r.CurrentGeneration) && r.CurrentGeneration.BootID != old.BootID && r.CurrentGeneration.MachineIDHash == old.MachineIDHash && r.CurrentGeneration.Architecture == old.Architecture && r.TerminationBasis == RebootCollectionBasis && r.RuntimeAbsent && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(c.IssuedAt)
}

// CurrentGenerationSHA256 is the generation hash the helper's grant was bound
// to when it published this receipt.
func (r RebootCollectionResult) CurrentGenerationSHA256() string {
	return r.CurrentGeneration.hash()
}

// NewRebootCollectionResult deterministically assembles the receipt for an
// exact resource plan and quarantine identity. Building a receipt deletes
// nothing and proves nothing; only the helper publishes one after deletion.
func NewRebootCollectionResult(c RebootCollectionCommand, g RecoveryGraph, resources []RebootCollectionResource, quarantine ObjectIdentity, current HostGeneration, completed time.Time) RebootCollectionResult {
	intent := rebootHash("collection-intent", rebootCollectionIntentFor(c, g, resources))
	return RebootCollectionResult{Version: 1, CommandSHA256: c.SHA256For(g), GraphSHA256: g.SHA256(), IntentSHA256: intent, QuarantineIdentity: quarantine, QuarantinedSHA256: rebootHash("collection-quarantined", rebootCollectionQuarantined{1, intent, quarantine}), Resources: resources, RemovedBytes: collectionRemovedBytes(resources), OldBootID: c.Registration.OldGeneration.BootID, CurrentGeneration: current, TerminationBasis: RebootCollectionBasis, RuntimeAbsent: true, CompletedAt: completed}
}

// CurrentGenerationAllowed is the generation rule shared by CP authorization
// and the helper: same machine identity and architecture, a different boot.
func (c RebootCollectionCommand) CurrentGenerationAllowed(current GenerationObservation) bool {
	old := c.Registration.OldGeneration
	return current.Valid() && rebootGenerationValid(current.Generation) && current.Generation.BootID != old.BootID && current.Generation.MachineIDHash == old.MachineIDHash && current.Generation.Architecture == old.Architecture
}

// CollectRegisteredRoot removes the exact registered storage of a reboot-
// retired machine. It is recovery-only and never opens an ordinary manager.
func CollectRegisteredRoot(ctx context.Context, p RebootRecoveryPolicy, in RebootCollectionExecution, observe func(context.Context) (GenerationObservation, error)) (RebootCollectionResult, error) {
	return collectRegisteredRoot(ctx, p, in, observe, "/proc", nil)
}

// collectionLiveRouteOperations lists the selected operations whose Route
// node is the live fleet/<op>.json. A retired route node
// (docs/fleet-route-retention.md R16) sits under its owner directory and
// moves with it: it is never a top of its own.
func collectionLiveRouteOperations(g RecoveryGraph, operations []string) []string {
	live := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Route != nil && n.Path == liveRouteNodePath(n.Route.OperationID) {
			live[n.Route.OperationID] = true
		}
	}
	var out []string
	for _, id := range operations {
		if live[id] {
			out = append(out, id)
		}
	}
	return out
}
