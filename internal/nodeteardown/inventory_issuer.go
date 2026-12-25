package nodeteardown

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Offline contract experiment only. Authority is independently authenticated
// current state, never decoded from the export. Snapshot must advance on any
// change to the node's history or holds. Challenge belongs to one review.
type inventoryAuthority struct {
	Qualification                                             inventoryQualification
	OrdinaryAssignments                                       teardownproof.AssignmentHead
	PublicKey                                                 ed25519.PublicKey
	Actor, NodeID, InstallPlanSHA256, Challenge, ExportSHA256 string
	PlatformAdmin, Disabled                                   bool
	Snapshot                                                  uint64
}

// An independent authenticated source must read current authority on each
// call, including after the locked comparison. The export never selects it.
type inventoryAuthoritySource func() (inventoryAuthority, error)

type inventoryExport = teardownproof.SignedReview

type inventoryClaims = teardownproof.Claims
type inventoryMachine = teardownproof.Machine
type inventoryOwnerEvidence = teardownproof.Terminal

type inventoryObservation struct {
	NodeID, Hostname, MachineIDHash, InstallPlanSHA256 string
	AcceptedGenerationSHA256                           string
	Decision                                           []byte
	Owners                                             []inventoryOwnerEvidence
}

// Deliberately incomplete. No root descriptor, profiles or request output.
type inventoryPreview struct {
	Version                                                          int
	GenerationWorkspaceRole, NodeID, InstallPlanSHA256, ExportSHA256 string
	QualificationReceiptSHA256                                       string
	OldGeneration                                                    hostruntime.HostGeneration
	Owners                                                           []hostruntime.RecoveryOwnerClaim
}

const inventoryExportKind = teardownproof.Kind

var (
	inventoryID         = regexp.MustCompile(`^[0-9a-f]{32}$`)
	errInventoryPreview = errors.New("teardown inventory preview refused")
)

func composeInventoryPreview(signed inventoryExport, current inventoryAuthority, local inventoryObservation, now time.Time) (inventoryPreview, error) {
	return verifyInventoryPreview(signed, func() (inventoryAuthority, error) { return current, nil }, local, func() time.Time { return now }, nil, nil, nil)
}

func verifyInventoryPreview(signed inventoryExport, source inventoryAuthoritySource, local inventoryObservation, clock func() time.Time, read inventoryPairedReader, recheck, confirmCheckpoint func() bool) (inventoryPreview, error) {
	return verifyHistoryPreview(signed, source, local, clock, inventoryWalk{paired: read}, recheck, confirmCheckpoint)
}

// A basic preview has no walk. A reviewed export selects exactly one
// reader, and its signed proof section must agree with that choice.
type inventoryWalk struct {
	paired                                        inventoryPairedReader
	ordinary                                      func(inventoryWalkKeys) (ordinaryObservation, error)
	witnessKey, revalidationKey, pairedRefreshKey string
}

func verifyHistoryPreview(signed inventoryExport, source inventoryAuthoritySource, local inventoryObservation, clock func() time.Time, walk inventoryWalk, recheck, confirmCheckpoint func() bool) (inventoryPreview, error) {
	if source == nil || clock == nil || len(local.Decision) > MaxDecisionBytes || len(local.Owners) > 1024 {
		return inventoryPreview{}, errInventoryPreview
	}
	// Capture bounded local evidence before either authority callback can
	// reuse its buffers, including during the very first witness challenge.
	decision := bytes.Clone(local.Decision)
	receipts := slices.Clone(local.Owners)
	unchanged := func() bool {
		return bytes.Equal(local.Decision, decision) && slices.Equal(local.Owners, receipts)
	}
	current, err := source()
	now := clock()
	if err != nil || !unchanged() || !current.PlatformAdmin || current.Disabled || !nodeID.MatchString(current.Actor) ||
		!inventoryKeyPresent(current.PublicKey) || len(signed.Body) > 4<<20 ||
		FileSHA256(signed.Body) != current.ExportSHA256 || !ed25519.Verify(current.PublicKey, signed.Body, signed.Signature) {
		return inventoryPreview{}, errInventoryPreview
	}
	// A source may reuse its key buffer at the second observation.
	current.PublicKey = bytes.Clone(current.PublicKey)
	var c inventoryClaims
	if json.Unmarshal(signed.Body, &c) != nil {
		return inventoryPreview{}, errInventoryPreview
	}
	// Only the exact typed encoding is admitted, including field spelling,
	// order and presence. Duplicate and unknown keys cannot round-trip.
	canonical, err := json.Marshal(c)
	if err != nil || !bytes.Equal(canonical, signed.Body) || c.Kind != inventoryExportKind ||
		!inventoryID.MatchString(c.QualificationChallengeID) || c.QualificationChallengeID != current.Qualification.QualificationChallengeID ||
		!hexDigest.MatchString(c.QualificationReceiptSHA256) ||
		c.Actor != current.Actor || c.NodeID != current.NodeID || c.InstallPlanSHA256 != current.InstallPlanSHA256 ||
		c.Snapshot == 0 || c.Snapshot != current.Snapshot || !hexDigest.MatchString(c.Challenge) || c.Challenge != current.Challenge ||
		c.IssuedAt <= 0 || c.IssuedAt > now.Unix() || now.Unix() >= c.ExpiresAt || c.ExpiresAt-c.IssuedAt > 300 {
		return inventoryPreview{}, errInventoryPreview
	}
	d, ok := completedInventoryDecision(local.Decision)
	if !ok || d.NodeID != local.NodeID || d.NodeID != c.NodeID || d.Hostname != local.Hostname ||
		d.InstallPlanDigest != local.InstallPlanSHA256 || d.InstallPlanDigest != c.InstallPlanSHA256 ||
		d.MachineIDHash != local.MachineIDHash || d.MachineIDHash != c.Generation.MachineIDHash ||
		!c.Generation.ValidQualificationGeneration() || c.Generation.SHA256() != local.AcceptedGenerationSHA256 {
		return inventoryPreview{}, errInventoryPreview
	}

	if len(c.Machines) == 0 || len(c.Machines) > 1024 || len(c.Machines) != len(local.Owners) {
		return inventoryPreview{}, errInventoryPreview
	}
	observed := make(map[string]inventoryOwnerEvidence, len(local.Owners))
	for _, e := range local.Owners {
		observed[e.Owner.OwnerOperationID] = e
	}
	machines := make(map[string]bool)
	operations := make(map[string]bool)
	owners := make([]hostruntime.RecoveryOwnerClaim, 0, len(c.Machines))
	for _, m := range c.Machines {
		e := m.Evidence
		o := e.Owner
		if m.NodeID != c.NodeID || m.InstallPlanSHA256 != c.InstallPlanSHA256 || !m.Deleted || !m.ReservationReleased ||
			!inventoryID.MatchString(o.OwnerOperationID) || !inventoryID.MatchString(o.ProjectID) || !inventoryID.MatchString(o.MachineID) ||
			!inventoryID.MatchString(e.HeadOperationID) || !hexDigest.MatchString(e.StopSHA256) || !hexDigest.MatchString(e.DeleteSHA256) ||
			e.GenerationSHA256 != local.AcceptedGenerationSHA256 || machines[o.MachineID] ||
			operations[o.OwnerOperationID] || operations[e.HeadOperationID] || observed[o.OwnerOperationID] != e {
			return inventoryPreview{}, errInventoryPreview
		}
		delete(observed, o.OwnerOperationID)
		machines[o.MachineID] = true
		operations[o.OwnerOperationID] = true
		operations[e.HeadOperationID] = true
		owners = append(owners, o)
	}
	slices.SortFunc(owners, func(a, b hostruntime.RecoveryOwnerClaim) int {
		return strings.Compare(a.OwnerOperationID, b.OwnerOperationID)
	})
	preview := inventoryPreview{
		Version: 2, GenerationWorkspaceRole: hostruntime.RecoveryQualificationLane,
		NodeID: c.NodeID, InstallPlanSHA256: c.InstallPlanSHA256, ExportSHA256: current.ExportSHA256,
		OldGeneration: c.Generation, Owners: owners, QualificationReceiptSHA256: c.QualificationReceiptSHA256,
	}
	reviewed := walk.paired != nil || walk.ordinary != nil
	if (walk.paired != nil) != (c.Paired != nil) || reviewed != (recheck != nil) || !reviewed && confirmCheckpoint != nil {
		return inventoryPreview{}, errInventoryPreview
	}
	if walk.ordinary != nil && (c.Paired != nil || confirmCheckpoint == nil || walk.witnessKey == "" || current.OrdinaryAssignments == (teardownproof.AssignmentHead{})) {
		return inventoryPreview{}, errInventoryPreview
	}
	// Keep the full witnessed tip in the value compared on refresh. Its
	// digest alone cannot detect an intervening unrelated audit event.
	head := current.OrdinaryAssignments
	if head != (teardownproof.AssignmentHead{}) {
		a := head.Anchor
		if !reviewed || !hexDigest.MatchString(head.AssignmentsSHA256) || !a.WithinReviewLimit() || a.Hash == [32]byte{} ||
			a.NodeID != preview.NodeID || a.InstallPlanSHA256 != preview.InstallPlanSHA256 || a.GenerationSHA256 != local.AcceptedGenerationSHA256 {
			return inventoryPreview{}, errInventoryPreview
		}
	}
	if reviewed {
		if !current.independentKeys() {
			return inventoryPreview{}, errInventoryPreview
		}
		var expected inventoryPairedIndex
		if walk.paired != nil {
			var ok bool
			expected, ok = pairedIndex(*c.Paired, owners)
			if !ok {
				return inventoryPreview{}, errInventoryPreview
			}
		}
		// Isolate the authenticated output from the reader's slices and
		// nested generation pointers, even if it retains its input.
		raw, err := json.Marshal(preview)
		if err != nil {
			return inventoryPreview{}, errInventoryPreview
		}
		keys := inventoryWalkKeys{witnessKey: walk.witnessKey, revalidationKey: walk.revalidationKey, pairedRefreshKey: walk.pairedRefreshKey, inventoryQualification: current.Qualification, inventoryKey: base64.RawURLEncoding.EncodeToString(current.PublicKey)}
		matchesLocal := func() bool {
			var scope inventoryPreview
			if !unchanged() || json.Unmarshal(raw, &scope) != nil {
				return false
			}
			if walk.ordinary != nil {
				observation, err := walk.ordinary(keys)
				return err == nil && observation.matches(scope, receipts, head.AssignmentsSHA256)
			}
			actual, ok := walk.paired(scope, expected.journalOwners(scope.Owners), keys, head.AssignmentsSHA256)
			return ok && expected.matches(actual)
		}
		// Each walk, authority refresh and final recheck can block. Stop at
		// the first stale observation, even if a later wall clock correction
		// would put the export back inside its validity window.
		last := now.Round(0)
		fresh := func() bool {
			sample := clock().Round(0)
			if !unchanged() || sample.Before(last) || sample.Unix() >= c.ExpiresAt {
				return false
			}
			last = sample
			return true
		}
		for range 2 {
			if !matchesLocal() || !fresh() {
				return inventoryPreview{}, errInventoryPreview
			}
			after, err := source()
			if err != nil || !reflect.DeepEqual(current, after) || !fresh() {
				return inventoryPreview{}, errInventoryPreview
			}
		}
		// The last authority challenge and the installation rebuild can
		// outlive the evidence in the second walk. Re-read the complete
		// graph against the same signed scope before checking the pinned
		// checkpoint one last time.
		if !recheck() || !fresh() || !matchesLocal() || !fresh() {
			return inventoryPreview{}, errInventoryPreview
		}
		if confirmCheckpoint != nil && (!confirmCheckpoint() || !fresh()) {
			return inventoryPreview{}, errInventoryPreview
		}
	}
	return preview, nil
}

// Inventory attribution needs an enrolled node and completed work. A lab
// loss decision can be valid for other purposes but cannot prove completion.
func completedInventoryDecision(raw []byte) (Decision, bool) {
	d, err := DecodeDecision(raw)
	if err != nil || d.WorkloadTeardown != WorkloadTeardownCompleted || d.Enrollment != EnrollmentEnrolled {
		return Decision{}, false
	}
	canonical, err := json.Marshal(d)
	return d, err == nil && bytes.Equal(canonical, raw)
}
