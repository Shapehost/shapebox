package m5purge

import "github.com/ccycv/agents-cloud/internal/m3teardown"

type (
	Record    = m3teardown.Record
	Inventory = m3teardown.Inventory
)

// PlanOptions are the operator's inputs, copied from the teardown report.
// Both must equal the bound Teardown: they are a check that the operator
// purges the archive the report describes, not a way to select another one.
type PlanOptions struct {
	ManifestSHA256 string
	Anchors        []string
}

// ArchivedTarget is one archived tree as the teardown recorded it: a renamed
// entry (Copy false, identities are r4's records) or the lab filesystem copy
// (Copy true, identities are plan's observation).
type ArchivedTarget struct {
	Index           int    `json:"index"`
	Source          string `json:"source"`
	Target          string `json:"target"`
	Mutation        string `json:"mutation"`
	Present         bool   `json:"present"`
	Copy            bool   `json:"copy,omitempty"`
	InventorySHA256 string `json:"inventory_sha256,omitempty"`
	Paths           int    `json:"paths,omitempty"`
}

// TeardownBinding is every teardown record the purge read, by hash.
type TeardownBinding struct {
	Name                 string           `json:"teardown"`
	Abandon              string           `json:"abandon,omitempty"`
	StateDir             string           `json:"state_dir"`
	ManifestSHA256       string           `json:"manifest_sha256"`
	ReceiptSHA256        string           `json:"receipt_sha256"`
	SettledSHA256        string           `json:"settled_step_sha256"`
	LabStepSHA256        string           `json:"lab_archive_step_sha256"`
	InstallJournalSHA256 string           `json:"install_journal_sha256"`
	DumpSHA256           string           `json:"database_dump_sha256"`
	Database             string           `json:"database"`
	ControlPlaneUID      uint32           `json:"control_plane_uid"`
	ControlPlaneGID      uint32           `json:"control_plane_gid"`
	Anchors              []string         `json:"anchors"`
	Archived             []ArchivedTarget `json:"archived"`
	// LabSkipped are the lab paths r4 verified in place and never copied
	// (receipt verified_not_copied), with their digests.
	LabSkipped map[string]string `json:"lab_verified_not_copied"`
	// LabSpecials are the special files r4 recorded and did not copy.
	LabSpecials []string `json:"lab_special_files_not_copied"`
	// LabNotArchived and LossDecisionSHA256 are the accept-loss route's
	// record (receipt m5.lab_fs_archive.not_archived and its decision
	// digest): the lab image r4 removed unattached, whose contents are not
	// archived. Empty for a teardown that copied its lab filesystem.
	LabNotArchived     string `json:"lab_not_archived,omitempty"`
	LossDecisionSHA256 string `json:"loss_decision_sha256,omitempty"`
	// LabRequired are the binding's required lab files (Exact
	// RequiredLabFiles, lab-fs relative), each a regular file of the copy
	// in the teardown's records. Empty for every binding but m-d.
	LabRequired []string `json:"lab_required_files,omitempty"`
}

// RequiredLabFile is one required lab file as plan observed it in the live
// lab copy (its record with the copy's device and inode).
type RequiredLabFile struct {
	Path   string `json:"path"`
	Record Record `json:"record"`
}

// Removal is one file the purge unlinks. For a renamed tree its Record is
// the teardown's record; for the lab copy it is the settled record with the
// device and inode plan observed.
type Removal struct {
	Index  int    `json:"index"`
	Class  string `json:"class"`
	Source string `json:"source"`
	Anchor string `json:"anchor"`
	Target string `json:"target"`
	Rel    string `json:"rel"`
	Path   string `json:"path"`
	Owner  Owner  `json:"owner"`
	Record Record `json:"record"`
}

// AnchorState is the live identity of one anchor at plan: its directory, its
// owner record, its filesystem type and the sha256 of its full inventory.
type AnchorState struct {
	Path            string `json:"path"`
	FSType          int64  `json:"fs_type"`
	Record          Record `json:"record"`
	OwnerRecord     Record `json:"owner_record"`
	InventorySHA256 string `json:"inventory_sha256"`
	Paths           int    `json:"paths"`
}

// StatRecord is a stat-only identity (no content read): a retained anchor's
// paths. ctime moves on every write, chmod, chown, link or rename of the
// inode, and userland cannot set it.
type StatRecord struct {
	Mode  uint32 `json:"mode"`
	Dev   uint64 `json:"dev"`
	Ino   uint64 `json:"ino"`
	Nlink uint64 `json:"nlink"`
	UID   uint32 `json:"uid"`
	GID   uint32 `json:"gid"`
	Size  int64  `json:"size"`
	Mtime int64  `json:"mtime_ns"`
	Ctime int64  `json:"ctime_ns"`
}

// RetainedAnchor is one other teardown's anchor (every
// .agents-cloud-recovery-* or .recovery-* sibling of the bound anchors),
// stat-inventoried at plan and required unchanged before and after every
// removal.
type RetainedAnchor struct {
	Path            string `json:"path"`
	Paths           int    `json:"paths"`
	InventorySHA256 string `json:"stat_inventory_sha256"`
}

// Plan is the reviewed purge plan (state/plan.json, root 0600).
type Plan struct {
	Version        int                  `json:"version"`
	Scope          string               `json:"scope"`
	Installation   string               `json:"installation"`
	Hostname       string               `json:"hostname"`
	VMUUID         string               `json:"vm_uuid"`
	PlanBootID     string               `json:"plan_boot_id"`
	Teardown       TeardownBinding      `json:"teardown"`
	Secrets        []Secret             `json:"secrets"`
	Removals       []Removal            `json:"removals"`
	KeptSecretLike []string             `json:"kept_secret_like_names"`
	KeptGuestData  []string             `json:"kept_guest_data"`
	Anchors        []AnchorState        `json:"anchors"`
	Before         map[string]Inventory `json:"anchors_before"`
	Retained       []RetainedAnchor     `json:"retained_anchors"`
	// TeardownState is the teardown's whole state directory (lock, manifest,
	// step records, database dump, receipt), kept as evidence and required
	// unchanged before the first removal and after the last.
	TeardownState Inventory `json:"teardown_state"`
	// RequiredLabFiles are the binding's required lab files as plan found
	// them in the live lab copy (absolute paths); apply requires each
	// present and unchanged before its first removal and after its last.
	// Omitted for every binding but m-d.
	RequiredLabFiles []RequiredLabFile `json:"required_lab_files,omitempty"`
}

// RemovedFile is one completed removal.
type RemovedFile struct {
	Removal
	AbsentAtResume bool `json:"absent_at_resume"`
}

// DirListing is one directory that held a removed file: its direct children
// before and after the purge (identities, hashes for files).
type DirListing struct {
	Path   string            `json:"path"`
	Before map[string]Record `json:"before"`
	After  map[string]Record `json:"after"`
}

// Receipt is the purge's own completion record (state/receipt.json).
type Receipt struct {
	Version                int                  `json:"version"`
	Scope                  string               `json:"scope"`
	Installation           string               `json:"installation"`
	Hostname               string               `json:"hostname"`
	VMUUID                 string               `json:"vm_uuid"`
	PlanSHA256             string               `json:"plan_sha256"`
	ApplyBootID            string               `json:"apply_boot_id"`
	Teardown               TeardownBinding      `json:"teardown"`
	Removed                []RemovedFile        `json:"removed"`
	Directories            []DirListing         `json:"directories"`
	AnchorsBeforeSHA256    map[string]string    `json:"anchors_before_sha256"`
	AnchorsAfterSHA256     map[string]string    `json:"anchors_after_sha256"`
	AnchorsAfter           map[string]Inventory `json:"anchors_after"`
	KeptPaths              int                  `json:"kept_paths"`
	Retained               []RetainedAnchor     `json:"retained_anchors"`
	RetainedUnchanged      bool                 `json:"retained_anchors_unchanged"`
	TeardownStateUnchanged bool                 `json:"teardown_state_unchanged"`
	FilesystemTypes        map[string]string    `json:"filesystem_types"`
	Overwrite              string               `json:"overwrite"`
	IndependentObservation string               `json:"independent_observation"`
}

// Withheld is printed instead of an enrollment ticket's hash: the product
// installer never publishes ticket contents or hashes.
const Withheld = "withheld"

// PrintableSHA is the sha256 a printed summary may show for a removal.
func (r Removal) PrintableSHA() string {
	if r.Class == "enrollment-ticket" {
		return Withheld
	}
	return r.Record.SHA256
}
