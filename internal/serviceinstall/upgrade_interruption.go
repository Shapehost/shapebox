package serviceinstall

import (
	"encoding/json"
	"fmt"
	"maps"

	"github.com/shapehost/shapebox/internal/release"
)

// Diagnostic categories only. No disposition permits mutation, a fresh
// attempt, service startup or automatic rollback. Zero always means stop.
type upgradeDisposition uint8

const (
	upgradeRetainUnknown upgradeDisposition = iota
	upgradeInspectStaging
	upgradeInspectAdmission
	upgradeInspectBackups
	upgradeRetainStateRisk
	upgradeRetainReopened
)

// Presence includes a torn or unreadable marker. A failed absence check
// cannot establish either absence or a complete enumeration.
type upgradeMarkerState uint8

const (
	upgradeMarkerAbsent upgradeMarkerState = iota + 1
	upgradeMarkerPresent
)

// One independently enumerated, unfinished tail after an authenticated
// settled prefix. Proof is the historical observation at intent. Reviewed
// and NodeID are independent operator pins, never read from Records.
type upgradeInterruptedTail struct {
	NodeID, Reviewed, Directory string
	Proof                       upgradeHistoricalProof
	Records                     map[string]string
	Exhaustive                  bool
	Reopen, Pending             upgradeMarkerState
}

// classifyUpgradeInterruption follows §§3.4 and 3.6. A record describes a
// completed journal write, not proof that the next action never started.
// Terminal receipts require separate review. Never accept one here.
func classifyUpgradeInterruption(prior upgradeReplayHistory, tail upgradeInterruptedTail) (upgradeDisposition, error) {
	refuse := func() (upgradeDisposition, error) { return upgradeRetainUnknown, ErrRecoveryRequired }
	stages := [...]string{
		"intent", "staged", "admission_closed", "helper_quiescent",
		"helper_stopped", "swap_intent", "swapped", "helper_started", "helper_verified",
		"admission_reopen_intent", "node_started", "node_verified", "completed",
	}
	count := len(tail.Records) - 1
	if !tail.Exhaustive || len(prior.Attempts) >= 1024 || count < 1 || count > len(stages) ||
		len(tail.Reviewed) != 64 || !validHash(tail.Reviewed) || tail.Directory != fmt.Sprintf("%04d-%s", len(prior.Attempts)+1, tail.Reviewed) ||
		!upgradeID.MatchString(tail.NodeID) || tail.NodeID != tail.Proof.NodeID {
		return refuse()
	}
	// The pending write follows the reopen intent but precedes node start.
	// Neither a missing file nor a decode failure can move a later attempt
	// back across this boundary.
	const reopen = 10 // tenth durable record, §3.4 stage 11
	if count < reopen {
		if tail.Reopen != upgradeMarkerAbsent || tail.Pending != upgradeMarkerAbsent {
			return refuse()
		}
	} else if tail.Reopen != upgradeMarkerPresent || (tail.Pending != upgradeMarkerPresent && !(count == reopen && tail.Pending == upgradeMarkerAbsent)) {
		return refuse()
	}
	var plan upgradeJournalPlan
	raw := tail.Records["plan.json"]
	if !canonicalUpgradeRecord(raw, &plan) || plan.Version != 1 || hash([]byte(raw)) != tail.Reviewed {
		return refuse()
	}
	b := plan.Binding
	binding := upgradeReplayBinding{FromReceiptSHA256: b.FromReceiptSHA256, PlanSHA256: tail.Reviewed, AuthorizationSHA256: b.AuthorizationSHA256}
	prev := tail.Reviewed
	for _, name := range stages[:count] {
		r := tail.Records[name+".json"]
		var stage upgradeJournalStage
		if !canonicalUpgradeRecord(r, &stage) || stage.Stage != name || stage.Binding != binding || stage.PreviousSHA256 != prev {
			return refuse()
		}
		prev = hash([]byte(r))
	}
	// Verify historical authority at intent, never at the recovery clock.
	// The interrupted grant remains consumed even if its release never ran.
	proof := tail.Proof
	used, err := consumedUpgradeAuthorizations(prior, proof.HeadReceiptSHA256)
	if err != nil || !maps.Equal(used, proof.Consumed) {
		return refuse()
	}
	for _, attempt := range prior.Attempts {
		if attempt.DirectoryPlanSHA256 == tail.Reviewed {
			return refuse()
		}
	}
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || validateUpgradePlanAuthority(b, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil {
		return refuse()
	}
	if _, ok := upgradedPlan(proof.Installed, proof.Manifest); !ok {
		return refuse()
	}
	switch stages[count-1] {
	case "intent":
		return upgradeInspectStaging, nil
	case "staged", "admission_closed":
		// The node may have stopped before admission_closed was recorded.
		return upgradeInspectAdmission, nil
	case "helper_quiescent", "helper_stopped", "swap_intent", "swapped", "helper_started", "helper_verified":
		// Once quiescence is recorded, a missing helper_stopped cannot
		// establish that the old helper still owns the runtime.
		return rollbackDisposition(proof, count)
	case "admission_reopen_intent", "node_started", "node_verified", "completed":
		return upgradeRetainReopened, nil
	default:
		return refuse()
	}
}

// Apply the same state and rollback floor checks to a verified forward
// prefix before recording rollback intent or classifying an interruption.
func rollbackDisposition(proof upgradeHistoricalProof, count int) (upgradeDisposition, error) {
	if proof.Compat == nil {
		return upgradeRetainUnknown, ErrRecoveryRequired
	}
	if proof.Compat.Record.HelperStartWritesState {
		return upgradeRetainStateRisk, nil
	}
	ok, err := satisfiesRollbackFloors(proof.upgradePlanEvidence, count)
	if err != nil {
		return upgradeRetainUnknown, err
	}
	if !ok {
		return upgradeRetainStateRisk, nil
	}
	return upgradeInspectBackups, nil
}

// Passing both floors alone never permits automatic rollback.
func satisfiesRollbackFloors(e upgradePlanEvidence, count int) (bool, error) {
	if order, err := release.CompareVersions(e.InstalledRelease, e.DataFloor); err != nil {
		return false, ErrRecoveryRequired
	} else if order < 0 {
		return false, nil
	}
	// Starting the candidate may precede the helper_started record.
	if count >= 7 {
		if e.Compat == nil {
			return false, ErrRecoveryRequired
		}
		order, err := release.CompareVersions(e.InstalledRelease, e.Compat.Record.NodeRollbackFloor)
		if err != nil {
			return false, ErrRecoveryRequired
		}
		return order >= 0, nil
	}
	return true, nil
}

// ErrUpgradedInstallation signals the presence of the upgrade directory.
// It makes no claim that an upgrade finished or its records are valid.
var ErrUpgradedInstallation = fmt.Errorf("%w: DATA/service-upgrade exists. Preserve all installation records. Upgrade verification (upgrade-verify) is unavailable", ErrRecoveryRequired)
