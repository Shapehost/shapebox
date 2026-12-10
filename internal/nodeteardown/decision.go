package nodeteardown

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

// Decision is the reviewed CP decision record of design §3.6 b, in the shape
// of m3teardown's RevocationDecision. Until the CP readiness statement (T5)
// exists it is the only CP interlock, and it is not a CP observation: the
// receipt always reports cp_unverified. Production use (Q4, decided
// 2026-12-05, U3) is a later code slice, so this revision accepts only Use == "lab_drill" and
// refuses every other value with decision_production_use_refused.
//
// Enrolled: the operator attests that typed workload teardown (stop and
// delete machines, dispose of checkpoints, snapshots and publications) is
// done or its loss accepted, and that the node is cordoned. Never enrolled:
// the operator attests that the unredeemed ticket was cancelled with
// `shapebox user enrollment-ticket-cancel --reason withdrawn`, and names the
// ticket and its reserved node ID.
type Decision struct {
	Version            int    `json:"version"`
	Kind               string `json:"kind"`
	Use                string `json:"use"`
	Hostname           string `json:"hostname"`
	MachineIDHash      string `json:"machine_id_hash"`
	InstallPlanDigest  string `json:"install_plan_sha256"`
	Enrollment         string `json:"enrollment"`
	NodeID             string `json:"node_id,omitempty"`
	WorkloadTeardown   string `json:"workload_teardown,omitempty"`
	TicketID           string `json:"ticket_id,omitempty"`
	ReservedNodeID     string `json:"reserved_node_id,omitempty"`
	TicketCancellation string `json:"ticket_cancellation,omitempty"`
	Reason             string `json:"reason"`
	DecidedBy          string `json:"decided_by"`
	Reference          string `json:"reference"`
}

const (
	DecisionVersion = 1
	DecisionKind    = "agents-cloud-node-teardown-decision"
	// MaxDecisionBytes bounds a decision record file.
	MaxDecisionBytes = 16384
	// Workload teardown attestations (enrolled shape).
	WorkloadTeardownCompleted    = "typed_teardown_completed"
	WorkloadTeardownAcceptedLoss = "loss_accepted"
	// TicketCancelledWithdrawn is the only never-enrolled attestation.
	TicketCancelledWithdrawn = "cancelled_withdrawn"
)

var (
	decisionText = regexp.MustCompile(`^[\x20-\x7e]{1,512}$`)
	ticketID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	hexDigest    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// DecodeDecision strictly decodes and validates a decision record. A record
// for any use other than the lab drill is refused (Q4).
func DecodeDecision(b []byte) (Decision, error) {
	var d Decision
	if len(b) > MaxDecisionBytes {
		return d, &Refusal{Reason: RefusalInvalidDecision}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return d, &Refusal{Reason: RefusalInvalidDecision}
	}
	if d.Version != DecisionVersion || d.Kind != DecisionKind {
		return d, &Refusal{Reason: RefusalInvalidDecision}
	}
	if d.Use != UseLabDrill {
		return d, &Refusal{Reason: RefusalDecisionProductionUse}
	}
	if d.Hostname == "" || len(d.Hostname) > 253 || !decisionText.MatchString(d.Hostname) || !hexDigest.MatchString(d.MachineIDHash) || !hexDigest.MatchString(d.InstallPlanDigest) {
		return d, &Refusal{Reason: RefusalInvalidDecision}
	}
	for _, s := range []string{d.Reason, d.DecidedBy, d.Reference} {
		if !decisionText.MatchString(s) {
			return d, &Refusal{Reason: RefusalInvalidDecision}
		}
	}
	switch d.Enrollment {
	case EnrollmentEnrolled:
		if !nodeID.MatchString(d.NodeID) || (d.WorkloadTeardown != WorkloadTeardownCompleted && d.WorkloadTeardown != WorkloadTeardownAcceptedLoss) || d.TicketID != "" || d.ReservedNodeID != "" || d.TicketCancellation != "" {
			return d, &Refusal{Reason: RefusalInvalidDecision}
		}
	case EnrollmentNeverEnrolled:
		if d.NodeID != "" || d.WorkloadTeardown != "" || !ticketID.MatchString(d.TicketID) || !nodeID.MatchString(d.ReservedNodeID) || d.TicketCancellation != TicketCancelledWithdrawn {
			return d, &Refusal{Reason: RefusalInvalidDecision}
		}
	default:
		return d, &Refusal{Reason: RefusalInvalidDecision}
	}
	return d, nil
}

// nodeID is the node identity shape the planner accepts from identity.json.
var nodeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// bindDecision binds a validated decision to the observed CP shape. It
// refuses a record for another host, plan or enrollment shape, and a record
// for an install whose enrollment could not be told.
func bindDecision(cp CP, host Host, installDigest string, d *Decision, sha string) (CP, error) {
	if d == nil {
		return cp, nil
	}
	if !hexDigest.MatchString(sha) {
		return cp, &Refusal{Reason: RefusalInvalidDecision}
	}
	// Q4: a record that is not for the lab drill is never bound, even when
	// a caller hands Build a Decision that did not come from DecodeDecision.
	if d.Use != UseLabDrill {
		return cp, &Refusal{Reason: RefusalDecisionProductionUse}
	}
	mismatch := &Refusal{Reason: RefusalDecisionMismatch}
	if d.Hostname != host.Hostname || d.MachineIDHash != host.MachineIDHash || d.InstallPlanDigest != installDigest || d.Enrollment != cp.Enrollment {
		return cp, mismatch
	}
	switch cp.Enrollment {
	case EnrollmentEnrolled:
		if d.NodeID != cp.NodeID {
			return cp, mismatch
		}
		cp.Binding = BindingDecisionRecord
	case EnrollmentNeverEnrolled:
		cp.Binding = BindingTicketCancellation
		cp.TicketID, cp.ReservedNodeID = d.TicketID, d.ReservedNodeID
	default:
		return cp, mismatch
	}
	cp.DecisionSHA256, cp.Verification, cp.Use = sha, VerificationCPUnverified, UseLabDrill
	return cp, nil
}

var errDecisionUnbound = errors.New("plan binds no CP decision record")
