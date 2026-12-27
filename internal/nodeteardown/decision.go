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
	DecisionKind    = "shapebox-node-teardown-decision"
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
	// Struct decoding folds case and accepts repeated names. Consume each
	// exact field once, preserving the operator's choice of order and spacing.
	fields := map[string]any{
		"version": &d.Version, "kind": &d.Kind, "use": &d.Use,
		"hostname": &d.Hostname, "machine_id_hash": &d.MachineIDHash, "install_plan_sha256": &d.InstallPlanDigest,
		"enrollment": &d.Enrollment, "node_id": &d.NodeID, "workload_teardown": &d.WorkloadTeardown,
		"ticket_id": &d.TicketID, "reserved_node_id": &d.ReservedNodeID, "ticket_cancellation": &d.TicketCancellation,
		"reason": &d.Reason, "decided_by": &d.DecidedBy, "reference": &d.Reference,
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return Decision{}, &Refusal{Reason: RefusalInvalidDecision}
	}
	for dec.More() {
		token, err := dec.Token()
		name, ok := token.(string)
		var raw json.RawMessage
		if err != nil || !ok || fields[name] == nil || dec.Decode(&raw) != nil ||
			string(raw) == "null" || json.Unmarshal(raw, fields[name]) != nil {
			return Decision{}, &Refusal{Reason: RefusalInvalidDecision}
		}
		delete(fields, name)
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') || dec.Decode(&struct{}{}) != io.EOF {
		return Decision{}, &Refusal{Reason: RefusalInvalidDecision}
	}
	if err := d.validate(); err != nil {
		return Decision{}, err
	}
	return d, nil
}

func (d Decision) validate() error {
	if d.Version != DecisionVersion || d.Kind != DecisionKind {
		return &Refusal{Reason: RefusalInvalidDecision}
	}
	if d.Use != UseLabDrill {
		return &Refusal{Reason: RefusalDecisionProductionUse}
	}
	if d.Hostname == "" || len(d.Hostname) > 253 || !decisionText.MatchString(d.Hostname) || !hexDigest.MatchString(d.MachineIDHash) || !hexDigest.MatchString(d.InstallPlanDigest) {
		return &Refusal{Reason: RefusalInvalidDecision}
	}
	for _, s := range []string{d.Reason, d.DecidedBy, d.Reference} {
		if !decisionText.MatchString(s) {
			return &Refusal{Reason: RefusalInvalidDecision}
		}
	}
	switch d.Enrollment {
	case EnrollmentEnrolled:
		if !nodeID.MatchString(d.NodeID) || (d.WorkloadTeardown != WorkloadTeardownCompleted && d.WorkloadTeardown != WorkloadTeardownAcceptedLoss) || d.TicketID != "" || d.ReservedNodeID != "" || d.TicketCancellation != "" {
			return &Refusal{Reason: RefusalInvalidDecision}
		}
	case EnrollmentNeverEnrolled:
		if d.NodeID != "" || d.WorkloadTeardown != "" || !ticketID.MatchString(d.TicketID) || !nodeID.MatchString(d.ReservedNodeID) || d.TicketCancellation != TicketCancelledWithdrawn {
			return &Refusal{Reason: RefusalInvalidDecision}
		}
	default:
		return &Refusal{Reason: RefusalInvalidDecision}
	}
	return nil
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
	// Direct Build callers must satisfy the same interlock as file inputs.
	if err := d.validate(); err != nil {
		return cp, err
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
