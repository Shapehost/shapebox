package nodeteardown

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"io"
)

const (
	ReceiptVersion = 1
	ReceiptKind    = "shapebox-node-teardown-receipt"
	// MaxReceiptBytes bounds a receipt file.
	MaxReceiptBytes = 8 << 20
	// AnchorPrefix names this tool's archive anchors: AnchorPrefix + the plan
	// file SHA-256, one per archive root (/etc, /opt, /var/lib, DATA). The
	// planner refuses any anchor with this prefix, so a later plan never
	// continues or adopts an earlier run.
	AnchorPrefix = ".shapebox-node-teardown-"
	// AnchorOwnerName is the owner record inside each anchor.
	AnchorOwnerName = ".owner.json"
	// AnchorKind is the kind of that owner record.
	AnchorKind = "shapebox-node-teardown-anchor"
	// JournalDirName is the teardown journal below DATA (§3.4 step 2).
	JournalDirName = "service-teardown"
)

// Inventory-backed v1 plans lack the signed export and fresh approval check.
const RefusalInventoryAuthorityRequired = "inventory_authority_required"

// Apply refusals and statuses (in addition to the planner's).
const (
	RefusalPlanSHA256Mismatch   = "plan_sha256_mismatch"
	RefusalInvalidPlan          = "invalid_teardown_plan"
	RefusalPlanNotApplicable    = "plan_not_applicable"
	RefusalCPUnbound            = "cp_unbound"
	RefusalConfirmMismatch      = "confirmation_mismatch"
	RefusalInputMismatch        = "plan_input_mismatch"
	RefusalPlanChanged          = "plan_changed"
	RefusalForeignJournal       = "teardown_journal_foreign"
	RefusalRecoveryRequired     = "teardown_recovery_required"
	RefusalHelperNotStopped     = "helper_not_stopped"
	RefusalUnitNotStopped       = "unit_not_stopped"
	RefusalCrossFilesystem      = "cross_filesystem_archive"
	RefusalMountInside          = "mount_inside_archived_tree"
	RefusalForwardingOutside    = "forwarding_outside_contract"
	RefusalApplySeamMissing     = "apply_environment_incomplete"
	RefusalInvalidReceipt       = "invalid_receipt"
	StatusChecked               = "checked"
	StatusApplied               = "applied"
	StatusAlreadyApplied        = "already_applied"
	StatusVerified              = "verified"
	ForwardingRolledBack        = "rolled_back"
	ForwardingAlreadyRolledBack = "already_rolled_back"
	ForwardingNotPlanned        = "not_planned"
)

// StepOutcome is one step's result as the receipt reports it.
type StepOutcome struct {
	Step    int    `json:"step"`
	Kind    string `json:"kind"`
	Object  string `json:"object"`
	Outcome string `json:"outcome"`
}

// Archived is one object moved into an anchor: its old path, new path and
// the identity it had (and still has: a rename keeps the inode).
type Archived struct {
	Step     int      `json:"step"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Class    string   `json:"class"`
	Identity Identity `json:"identity"`
}

// Anchor is one archive anchor (root-owned 0700, with an owner record).
type Anchor struct {
	fsidentity.Stamp
	Root   string `json:"root"`
	Path   string `json:"path"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// Receipt is written once, after the last step (§3.4 step 8).
type Receipt struct {
	Version    int           `json:"version"`
	Kind       string        `json:"kind"`
	Scope      string        `json:"scope"`
	PlanSHA256 string        `json:"plan_sha256"`
	PlanDigest string        `json:"plan_digest"`
	Host       Host          `json:"host"`
	Install    Install       `json:"install"`
	CP         CP            `json:"cp"`
	Units      []string      `json:"units"`
	Steps      []StepOutcome `json:"steps"`
	Anchors    []Anchor      `json:"anchors"`
	Archived   []Archived    `json:"archived"`
	Forwarding string        `json:"forwarding"`
	Retained   []Retained    `json:"retained"`
	Digest     string        `json:"digest"`
}

func (r Receipt) digest() string {
	r.Digest = ""
	b, _ := json.Marshal(r)
	s := sha256.Sum256(append([]byte("agents-cloud/node-teardown-receipt/v1\x00"), b...))
	return hex.EncodeToString(s[:])
}

// EncodeReceipt returns the canonical receipt bytes.
func EncodeReceipt(r Receipt) ([]byte, error) {
	if r.Digest != r.digest() {
		return nil, errors.New("receipt digest mismatch")
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if len(b) > MaxReceiptBytes {
		return nil, errors.New("receipt exceeds bound")
	}
	return b, nil
}

// DecodeReceipt strictly decodes a receipt and checks its digest and
// canonical encoding.
func DecodeReceipt(b []byte) (Receipt, error) {
	var r Receipt
	bad := &Refusal{Reason: RefusalInvalidReceipt}
	if len(b) > MaxReceiptBytes {
		return r, bad
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF {
		return r, bad
	}
	if r.Version != ReceiptVersion || r.Kind != ReceiptKind || r.Scope != PlanScope || r.Digest != r.digest() || !hexDigest.MatchString(r.PlanSHA256) {
		return r, bad
	}
	if again, err := EncodeReceipt(r); err != nil || !bytes.Equal(again, b) {
		return r, bad
	}
	return r, nil
}

// VerifyReport is teardown-verify's result. Problems name objects, never
// their contents.
type VerifyReport struct {
	Status   string   `json:"status"`
	Checked  int      `json:"checked"`
	Problems []string `json:"problems"`
}
