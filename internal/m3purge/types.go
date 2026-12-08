package m3purge

import "github.com/shapehost/shapebox/internal/m3teardown"

type (
	Record    = m3teardown.Record
	Inventory = m3teardown.Inventory
)

// PlanOptions are the operator's inputs, copied from the teardown report.
// Both must equal Bound: they are a check that the operator purges the
// archive the report describes, not a way to select another one.
type PlanOptions struct {
	ManifestSHA256 string
	Anchors        []string
}

// ArchivedTarget is one archived entry as the teardown recorded it.
type ArchivedTarget struct {
	Index           int    `json:"index"`
	Source          string `json:"source"`
	Target          string `json:"target"`
	Mutation        string `json:"mutation"`
	Present         bool   `json:"present"`
	InventorySHA256 string `json:"inventory_sha256,omitempty"`
	Paths           int    `json:"paths,omitempty"`
}

// TeardownBinding is every teardown record the purge read, by hash.
type TeardownBinding struct {
	StateDir             string           `json:"state_dir"`
	ManifestSHA256       string           `json:"manifest_sha256"`
	ReceiptSHA256        string           `json:"receipt_sha256"`
	SettledSHA256        string           `json:"settled_step_sha256"`
	ForwardingSHA256     string           `json:"forwarding_step_sha256"`
	InstallJournalSHA256 string           `json:"install_journal_sha256"`
	DumpSHA256           string           `json:"database_dump_sha256"`
	Database             string           `json:"database"`
	ControlPlaneUID      uint32           `json:"control_plane_uid"`
	ControlPlaneGID      uint32           `json:"control_plane_gid"`
	Anchors              []string         `json:"anchors"`
	Archived             []ArchivedTarget `json:"archived"`
}

// Removal is one file the purge unlinks: its identity is the teardown's
// record of it, never a live observation.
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

// RetainedAnchor is one 18 November anchor (H3 = retain), deep-inventoried
// at plan and required unchanged before and after every removal.
type RetainedAnchor struct {
	Path      string    `json:"path"`
	Present   bool      `json:"present"`
	Inventory Inventory `json:"inventory,omitempty"`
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
	Anchors        []AnchorState        `json:"anchors"`
	Before         map[string]Inventory `json:"anchors_before"`
	Retained       []RetainedAnchor     `json:"retained_anchors"`
	// TeardownState is the teardown's whole state directory (lock, manifest,
	// step records, database dump, receipt), kept as evidence and required
	// unchanged before the first removal and after the last.
	TeardownState Inventory `json:"teardown_state"`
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
