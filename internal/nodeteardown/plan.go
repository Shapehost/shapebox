// Package nodeteardown is the typed teardown model for failed node
// installations (CKP-02, docs/design/failed-installation-teardown.md).
//
// Slices T0–T2 are the read-only planner: it classifies every object of one
// installation by attribution (§3.2), refuses by name anything it cannot
// attribute, and emits a canonical plan with a SHA-256. Slice T3 adds Apply
// and Verify for a drained installation: units are stopped, every attributed
// object is archived by one renameat2(RENAME_NOREPLACE) into a root-only
// anchor per filesystem, and a receipt is written. Nothing is ever deleted,
// no kernel object is touched (T4/T7), and the account is retained (Q3). The
// control-plane step is a reviewed decision record that is accepted only for
// lab use (Q4, decided 2026-12-05, U3: production use is a later code slice); the receipt reports
// cp_unverified. It never acts on a pattern: names are matched by pattern
// only to refuse them.
//
// It does not import the one-run tools (d03teardown, m3teardown, m3purge,
// m5purge), and they do not import it (TestImportIsolation).
package nodeteardown

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"io"
	"strings"

	"github.com/shapehost/shapebox/internal/installer"
)

const (
	PlanVersion = 1
	PlanKind    = "shapebox-node-teardown-plan"
	// PlanScope says what this plan can be used for in this revision: the T3
	// apply of a drained installation, archive only, lab use only (Q4).
	PlanScope = "drained_archive_t3_lab_only"
	// MaxPlanBytes bounds a plan file (decoder and writer).
	MaxPlanBytes = 8 << 20
)

// Attribution classes (§3.2). K (kernel, T4) and E (evidence, T7) are not
// implemented; kernel objects are listed unattributed.
const (
	ClassJournal   = "J"
	ClassPlan      = "P"
	ClassDirectory = "D"
	ClassRuntime   = "R"
)

// Dispositions (§3.3).
const (
	DispositionArchive  = "archive"
	DispositionRollback = "rollback"
	DispositionStop     = "stop"
	DispositionRetain   = "retain"
	DispositionNone     = "none"
)

// Action kinds (§3.3), in apply order.
const (
	ActionUnitStop           = "unit_stop"
	ActionForwardingRollback = "forwarding_rollback"
	ActionUnitStopOneshot    = "unit_stop_oneshot"
	ActionResetFailed        = "reset_failed"
	ActionVerifyStopped      = "verify_stopped"
	ActionArchive            = "archive"
	ActionDaemonReload       = "daemon_reload"
)

// Install shapes (§1.2).
const (
	ShapeComplete   = "complete"
	ShapeIntentOnly = "intent_only"
)

// Enrollment shapes (§3.6).
const (
	EnrollmentEnrolled      = "enrolled"
	EnrollmentNeverEnrolled = "never_enrolled"
	EnrollmentUnknown       = "unknown"
)

// Whole-plan refusals: the planner writes nothing.
const (
	RefusalNoInstallation        = "no_installation"
	RefusalInvalidInstallPlan    = "invalid_install_plan"
	RefusalInstallPlanMismatch   = "install_plan_mismatch"
	RefusalJournalTampered       = "journal_tampered"
	RefusalUpgradeJournal        = "upgrade_journal_unsupported"
	RefusalHostChanged           = "host_changed"
	RefusalUnsafeDataDirectory   = "unsafe_data_directory"
	RefusalInstallerLockBusy     = "installer_lock_busy"
	RefusalUnitStateUnavailable  = "unit_state_unavailable"
	RefusalObservationFailed     = "observation_failed"
	RefusalUnsupportedPlatform   = "unsupported_platform"
	RefusalInventoryRequestShape = "invalid_inventory_request"
	RefusalInvalidDecision       = "invalid_decision"
	RefusalDecisionMismatch      = "decision_mismatch"
	RefusalDecisionProductionUse = "decision_production_use_refused"
	// RefusalRetentionViolation: a plan would act on (or not retain) an
	// object attributed AttributionDrainVerifiedRetained. Build and Decode
	// refuse it; no valid planner output has that shape.
	RefusalRetentionViolation = "retention_violation"
)

// AttributionDrainVerifiedRetained marks a workspace object attributed
// without an inventory request: the installer's drain verifier passed,
// every path is in a family the inventory reader accepts, and each owner is
// a completed machine delete or its loss was accepted by the decision record
// (workspace_linux.go; design docs/design/teardown-inventory-request.md).
// The evidence is local and unsigned, so such an object is only ever
// retained in place: no action may touch it or an ancestor, and a later
// purge (T6) must never delete it on this attribution (PurgeMayRemove).
const AttributionDrainVerifiedRetained = "drain_verified_retained"

// Reasons an object is unattributed (the plan is then not applicable).
const (
	ReasonUnplannedPath            = "unplanned_path"
	ReasonRecordedObjectMissing    = "recorded_object_missing"
	ReasonSymlink                  = "symlink"
	ReasonNonRegular               = "nonregular"
	ReasonHardLink                 = "hard_link"
	ReasonIdentityMismatch         = "identity_mismatch"
	ReasonContentMismatch          = "content_mismatch"
	ReasonDerivedSourceMissing     = "derived_source_unavailable"
	ReasonUnsafeAncestor           = "unsafe_ancestor"
	ReasonForeignEnableLink        = "foreign_enable_link"
	ReasonUnplannedEnableLink      = "enable_link_unplanned"
	ReasonForeignUnit              = "foreign_unit"
	ReasonForeignDropIn            = "foreign_drop_in"
	ReasonLegacyInstallationPath   = "legacy_installation_path"
	ReasonForeignAnchor            = "foreign_anchor"
	ReasonTeardownJournalPresent   = "teardown_journal_present"
	ReasonContentMount             = "mount_inside_archived_tree"
	ReasonContentSpecial           = "special_file_inside_archived_tree"
	ReasonContentBound             = "archived_tree_bound"
	ReasonNodeIdentityUnreadable   = "node_identity_unreadable"
	ReasonForwardingOutside        = "forwarding_outside_contract"
	ReasonKernelObject             = "kernel_object_requires_t4"
	ReasonUnplannedCgroup          = "unplanned_cgroup"
	ReasonWorkspaceProfile         = "workspace_profile_unavailable"
	ReasonWorkspaceOverlap         = "workspace_overlaps_installation"
	ReasonRuntimeNotDrained        = "runtime_not_drained"
	ReasonCheckpointDependency     = "checkpoint_dependency"
	ReasonDrainUnverified          = "drain_unverified"
	ReasonInventoryRequired        = "inventory_request_required"
	ReasonInventoryRequestMismatch = "inventory_request_mismatch"
	ReasonInventoryRefused         = "inventory_refused"
	ReasonWorkspaceBound           = "workspace_bound"
	// ReasonQualificationLaneNotInitial: a never-enrolled install's
	// workspace has a qualification lane directory that is not exactly the
	// empty one the helper's first start creates (workspace_linux.go).
	ReasonQualificationLaneNotInitial = "qualification_lane_not_initial"
	// ReasonOwnerNotDeleted: a workspace owner that is not a completed
	// machine delete, while the decision record attests
	// typed_teardown_completed or no decision is bound (completedDelete).
	ReasonOwnerNotDeleted = "owner_not_deleted"
	// ReasonRetainedShape: an enrolled node's qualification lane or
	// provenance directory that does not have the shape its writer leaves
	// (drainVerifiedChild).
	ReasonRetainedShape = "retained_object_shape"
)

// Refusal is a typed whole-plan refusal. Path names the object, never its
// contents.
type Refusal struct {
	Reason string `json:"reason"`
	Path   string `json:"path,omitempty"`
}

func (r *Refusal) Error() string {
	if r.Path == "" {
		return "teardown plan refused: " + r.Reason
	}
	return "teardown plan refused: " + r.Reason + " (" + r.Path + ")"
}

// Identity is an observed object identity. SHA256 is absent for secrets and
// directory content (D); Target is a symlink's text, never followed.
type Identity struct {
	fsidentity.Stamp
	Type   string `json:"type"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Links  uint64 `json:"nlink"`
	SHA256 string `json:"sha256,omitempty"`
	Target string `json:"target,omitempty"`
}

// Host binds the plan to one host and DATA filesystem (sameHost fields plus
// boot and hostname). The mount ID and DataDevice bind only within BootID;
// FilesystemUUID and DataInode bind in every boot
// (installer.CompareDataIdentity). A Host without FilesystemUUID binds
// every field in every boot.
// FilesystemUUID is omitted when empty, so a receipt written before it was
// recorded keeps its digest.
type Host struct {
	MachineIDHash  string `json:"machine_id_hash"`
	BootID         string `json:"boot_id"`
	Hostname       string `json:"hostname"`
	DataDir        string `json:"data_dir"`
	DataDevice     uint64 `json:"data_device"`
	DataInode      uint64 `json:"data_inode"`
	MountID        string `json:"mount_id"`
	FilesystemUUID string `json:"filesystem_uuid,omitempty"`
}

func (h Host) dataIdentity() installer.DataIdentity {
	return installer.DataIdentity{MachineIDHash: h.MachineIDHash, BootID: h.BootID, FilesystemUUID: h.FilesystemUUID, MountID: h.MountID, DataDevice: h.DataDevice, DataInode: h.DataInode}
}

// hostRefusal maps a CompareDataIdentity result to a refusal: an incomplete
// fresh observation is observation_failed, any difference host_changed with
// the field that differs.
func hostRefusal(diff string) error {
	switch diff {
	case "":
		return nil
	case installer.IdentityUnobserved:
		return &Refusal{Reason: RefusalObservationFailed, Path: "host"}
	}
	return &Refusal{Reason: RefusalHostChanged, Path: diff}
}

// Install binds the plan to the install journal and the reviewed install plan.
type Install struct {
	Shape                 string `json:"shape"`
	PlanDigest            string `json:"plan_sha256"`
	InstallPlanFileSHA256 string `json:"install_plan_file_sha256,omitempty"`
	IntentSHA256          string `json:"intent_sha256"`
	CompleteSHA256        string `json:"complete_sha256,omitempty"`
}

// CP is the control-plane shape (§3.6). Without --decision, Binding is
// "unbound" and Apply refuses. With a reviewed decision record it is
// "decision_record" (enrolled) or "ticket_cancellation_record" (never
// enrolled, with the cancelled ticket bound), Verification is always
// "cp_unverified" (T5 is not implemented) and Use is "lab_drill" (Q4).
type CP struct {
	Enrollment     string `json:"enrollment"`
	NodeID         string `json:"node_id,omitempty"`
	Revoked        bool   `json:"revocation_marker,omitempty"`
	RequiredStep   string `json:"required_step"`
	Binding        string `json:"binding"`
	DecisionSHA256 string `json:"decision_sha256,omitempty"`
	TicketID       string `json:"ticket_id,omitempty"`
	ReservedNodeID string `json:"reserved_node_id,omitempty"`
	Verification   string `json:"verification,omitempty"`
	Use            string `json:"use,omitempty"`
}

// CP bindings and the only verification and use T3 can report.
const (
	BindingUnbound            = "unbound"
	BindingDecisionRecord     = "decision_record"
	BindingTicketCancellation = "ticket_cancellation_record"
	VerificationCPUnverified  = "cp_unverified"
	UseLabDrill               = "lab_drill"
)

// Unit is the stable part of an observed unit (load state and files, not the
// volatile active state, so a unit in restart back-off yields one digest).
type Unit struct {
	Name          string `json:"name"`
	Planned       bool   `json:"planned"`
	LoadState     string `json:"load_state"`
	FragmentPath  string `json:"fragment_path"`
	DropInPaths   string `json:"drop_in_paths"`
	UnitFileState string `json:"unit_file_state"`
}

// Object is one classified object. ArchivedWith names the archived top-level
// object that carries it; State is "present" or "not_created".
type Object struct {
	Path  string `json:"path"`
	Class string `json:"class"`
	// Attribution is empty, or AttributionDrainVerifiedRetained.
	Attribution  string    `json:"attribution,omitempty"`
	Evidence     string    `json:"evidence"`
	State        string    `json:"state"`
	Disposition  string    `json:"disposition"`
	ArchivedWith string    `json:"archived_with,omitempty"`
	Secret       bool      `json:"secret,omitempty"`
	Identity     *Identity `json:"identity,omitempty"`
}

// Action is one apply step, in order. Nothing in this revision executes it.
type Action struct {
	Step        int       `json:"step"`
	Kind        string    `json:"kind"`
	Object      string    `json:"object"`
	Class       string    `json:"class,omitempty"`
	Disposition string    `json:"disposition"`
	Identity    *Identity `json:"identity,omitempty"`
}

type Retained struct {
	Object string `json:"object"`
	Reason string `json:"reason"`
}

type Unattributed struct {
	Object string `json:"object"`
	Reason string `json:"reason"`
	Type   string `json:"type,omitempty"`
}

// Plan is the canonical teardown plan (§3.3).
type Plan struct {
	Version      int            `json:"version"`
	Kind         string         `json:"kind"`
	Scope        string         `json:"scope"`
	Host         Host           `json:"host"`
	Install      Install        `json:"install"`
	CP           CP             `json:"cp"`
	Units        []Unit         `json:"units"`
	Objects      []Object       `json:"objects"`
	Actions      []Action       `json:"actions"`
	Retained     []Retained     `json:"retained"`
	Unattributed []Unattributed `json:"unattributed"`
	Applicable   bool           `json:"applicable"`
	Digest       string         `json:"digest"`
}

// digest is the SHA-256 of the canonical encoding with Digest empty.
func (p Plan) digest() string {
	p.Digest = ""
	b, _ := json.Marshal(p)
	s := sha256.Sum256(append([]byte("agents-cloud/node-teardown-plan/v1\x00"), b...))
	return hex.EncodeToString(s[:])
}

// Encode returns the canonical file bytes. Equal plans encode to equal bytes,
// so the file SHA-256 (the value T3's --plan-sha256 takes) is deterministic.
func Encode(p Plan) ([]byte, error) {
	if p.Digest != p.digest() {
		return nil, errors.New("plan digest mismatch")
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if len(b) > MaxPlanBytes {
		return nil, errors.New("plan exceeds bound")
	}
	return b, nil
}

// FileSHA256 is the SHA-256 of a plan file's bytes.
func FileSHA256(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Decode strictly decodes a plan file and verifies its digest and that the
// bytes are canonical.
func Decode(b []byte) (Plan, error) {
	var p Plan
	if len(b) > MaxPlanBytes {
		return p, errors.New("plan exceeds bound")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return p, errors.New("trailing JSON")
	}
	if p.Version != PlanVersion || p.Kind != PlanKind || p.Scope != PlanScope || p.Digest != p.digest() {
		return p, errors.New("invalid teardown plan")
	}
	if p.Applicable != (len(p.Unattributed) == 0) {
		return p, errors.New("applicability does not match unattributed objects")
	}
	if err := p.checkRetention(); err != nil {
		return p, err
	}
	again, err := Encode(p)
	if err != nil || !bytes.Equal(again, b) {
		return p, errors.New("non-canonical teardown plan")
	}
	return p, nil
}

// checkRetention refuses a plan in which an object attributed
// AttributionDrainVerifiedRetained is not a retained runtime object, is not
// listed as retained, or is the object of an action, inside one, or below
// one (an archive of an ancestor would move it).
func (p Plan) checkRetention() error {
	retained := map[string]bool{}
	for _, r := range p.Retained {
		retained[r.Object] = true
	}
	for _, o := range p.Objects {
		if o.Attribution == "" {
			continue
		}
		if o.Attribution != AttributionDrainVerifiedRetained || o.Disposition != DispositionRetain || o.Class != ClassRuntime || PurgeMayRemove(o) {
			return errors.New("drain-verified object not retained")
		}
		covered := false
		for r := range retained {
			covered = covered || o.Path == r || strings.HasPrefix(o.Path, r+"/")
		}
		if !covered {
			return errors.New("drain-verified object not listed as retained")
		}
		for _, a := range p.Actions {
			if a.Object == o.Path || strings.HasPrefix(a.Object, o.Path+"/") || strings.HasPrefix(o.Path, a.Object+"/") {
				return errors.New("action on a drain-verified object")
			}
		}
	}
	return nil
}

// PurgeMayRemove reports whether a later purge (slice T6) may delete the
// bytes of a planned object. Only archived objects are candidates. A
// retained object never is, and an object attributed
// AttributionDrainVerifiedRetained never is, whatever its disposition: its
// attribution rests on local, unsigned evidence. Deleting workspace bytes
// needs an inventory reader graph or a control-plane statement (T5) for
// exactly those owners.
func PurgeMayRemove(o Object) bool {
	return o.Disposition == DispositionArchive && o.Attribution == ""
}
