package m3teardown

// The dead node form of the w5-i2 abandon shape (runbook M-B attempt 3,
// coordinator decision of 23 November under the user's 2026-11-22
// delegation; no product change).
//
// M-B attempts 1 (#588) and 2 (#605) stopped because the W2′ node agent is
// dead and cannot come back: it stopped at the 10:12:44Z renewal, systemd's
// start limit left the unit failed/failed (NRestarts 6, then 5 after route
// 2's one reset-failed and start), and the agent's one-hour node
// certificate (internal/nodepki/pki.go:194) expired while it was down, so
// every start refuses it ("node agent failed: untrusted issued certificate",
// nodeclient/client.go:742 -> rotation.go:124). A revoke can therefore never
// reach the agent: #472's clean exit 77 and its revoked.json marker can
// never appear, and the success path's rule (m5NodeUnitAccepted,
// revokedNodeExit) can never pass.
//
// For the shape that binds a DeadNodeForm (w5-i2 only) the abandon mode
// accepts, with --revocation revoked, the node unit in exactly this form
// instead, and nothing near it:
//
//   - the unit: ActiveState=failed, SubState=failed, MainPID=0; its exit
//     record Result=exit-code, ExecMainCode=1 (exited, never a signal),
//     ExecMainStatus=1, NRestarts within the observed range, and systemd's
//     exec record of that last start held (ExecMainPID and its start time
//     non-zero: not the collected form);
//   - the control plane, read by r4 itself in one read-only REPEATABLE READ
//     snapshot (deadNodeQuery): the node row Revoked with revoked_at set
//     (M5-H7's CP-only revoke, which no agent acknowledged), the row's
//     cert_not_after and every certificate the CP ever issued for the node
//     (node_certificates: enrollment, rotation and recovery all insert there)
//     at or before the database's clock_timestamp(), and no unconsumed,
//     unexpired certificate recovery ticket. A revoked node can be issued no
//     new certificate (recoveryNode and Rotate refuse it), so the agent can
//     never again authenticate;
//   - no revoked.json marker is required (the agent never saw the revoke).
//
// The plan records the unit fields and the evidence (DeadNodeManifest).
// Apply re-checks both before every changing step (deadNodeGuard): the unit
// still exactly the planned dead form (never started since plan) until r4's
// own node stop, and afterwards only the form r4's reset-failed leaves (no
// start since); the evidence still equal to the plan, revoked_at still set
// and every certificate still expired, for as long as the database exists
// (until 08's drop intent; 07 dumped it). Every other r4 rule is unchanged:
// the success path and the w3c-f4 shape bind no DeadNodeForm.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
)

// DeadNodeForm is the dead node unit form an abandon shape accepts in place
// of #472's revoked exit.
type DeadNodeForm struct {
	// MinRestarts and MaxRestarts bound NRestarts (inclusive): the counts
	// the M-B windows observed on the dead unit.
	MinRestarts int
	MaxRestarts int
}

// RevokedExitDead is M5Manifest.RevokedExit for the dead node form.
const RevokedExitDead = "dead-certificate-expired"

// deadNodeForm is the selected abandon shape's dead node form, or nil.
func deadNodeForm() *DeadNodeForm {
	if a := m5Abandon(); a != nil {
		return a.DeadNode
	}
	return nil
}

// deadNodeUnit is the dead form's active, sub-state and main process.
func deadNodeUnit(u UnitState) bool {
	return u.ActiveState == "failed" && u.SubState == "failed" && u.MainPID == 0
}

// deadNodeDetail is the dead form's exit record: an exit with status 1 that
// systemd still holds, after a restart count in the observed range.
func deadNodeDetail(d UnitDetail, f *DeadNodeForm) bool {
	return f != nil && d.Result == "exit-code" && d.ExecMainCode == 1 && d.ExecMainStatus == 1 &&
		d.NRestarts >= f.MinRestarts && d.NRestarts <= f.MaxRestarts && d.ExecMainPID > 0 && d.ExecMainStartMonotonic > 0
}

// deadNodeReset is the node unit after r4's own stop and reset-failed of the
// planned dead form, with no start since: inactive/dead with no process,
// Result=success and no restart, and either the planned exec record kept or
// no exec record at all (systemd collected the unreferenced unit; route 2
// observed that form right after its reset-failed). A start since would
// leave another exec PID and start time.
func deadNodeReset(u UnitState, d, planned UnitDetail) bool {
	if !cleanlyStopped(u) || d.Result != "success" || d.NRestarts != 0 {
		return false
	}
	kept := d.ExecMainCode == planned.ExecMainCode && d.ExecMainStatus == planned.ExecMainStatus && d.ExecMainPID == planned.ExecMainPID && d.ExecMainStartMonotonic == planned.ExecMainStartMonotonic
	collected := d.ExecMainCode == 0 && d.ExecMainStatus == 0 && d.ExecMainPID == 0 && d.ExecMainStartMonotonic == 0
	return kept || collected
}

// DeadNodeEvidence is the control plane's record of the node (deadNodeQuery):
// its row and every certificate issued for it, with the expiries judged by
// the database's clock.
type DeadNodeEvidence struct {
	ID              string `json:"id"`
	State           string `json:"state"`
	RevokedAt       string `json:"revoked_at"`
	CertFingerprint string `json:"cert_fingerprint"`
	CertNotAfter    string `json:"cert_not_after"`
	CertExpired     bool   `json:"cert_expired"`
	// Certificates are every node_certificates row of the node, by expiry.
	Certificates []DeadNodeCertificate `json:"certificates"`
	// Unexpired counts the node's certificates with not_after after the read.
	Unexpired int `json:"certificates_unexpired"`
	// RecoveriesOpen counts unconsumed, unexpired certificate recovery
	// tickets of the node.
	RecoveriesOpen int `json:"certificate_recoveries_open"`
	// ReadAt is the database's clock_timestamp() at the read (UTC).
	ReadAt string `json:"read_at"`
}

// DeadNodeCertificate is one node_certificates row.
type DeadNodeCertificate struct {
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
	NotAfter    string `json:"not_after"`
	Expired     bool   `json:"expired"`
}

// utcText formats a timestamptz expression as UTC text with microseconds.
func utcText(expr string) string {
	return `to_char((` + expr + `) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`
}

// deadNodeQuery reads DeadNodeEvidence for the installation's reserved node.
// It issues no write. The node ID is the selected installation's, checked
// against faultID (32 lowercase hex) before use; no row reads as no output.
func deadNodeQuery() (string, error) {
	if !faultID.MatchString(ReservedNodeID) {
		return "", errors.New("reserved node ID is not 32 lowercase hex")
	}
	return `SELECT json_build_object(
 'id',n.id,'state',n.state,'revoked_at',COALESCE(` + utcText("n.revoked_at") + `,''),
 'cert_fingerprint',encode(n.cert_fingerprint,'hex'),'cert_not_after',` + utcText("n.cert_not_after") + `,'cert_expired',n.cert_not_after<=clock_timestamp(),
 'certificates',COALESCE((SELECT json_agg(json_build_object('fingerprint',encode(c.fingerprint,'hex'),'status',c.status,'not_after',` + utcText("c.not_after") + `,'expired',c.not_after<=clock_timestamp()) ORDER BY c.not_after,c.fingerprint) FROM node_certificates c WHERE c.node_id=n.id),'[]'::json),
 'certificates_unexpired',(SELECT count(*) FROM node_certificates c WHERE c.node_id=n.id AND c.not_after>clock_timestamp()),
 'certificate_recoveries_open',(SELECT count(*) FROM node_certificate_recoveries r WHERE r.node_id=n.id AND r.consumed_at IS NULL AND r.expires_at>clock_timestamp()),
 'read_at',` + utcText("clock_timestamp()") + `
) FROM nodes n WHERE n.id='` + ReservedNodeID + `'`, nil
}

func deadNodeSQL() (string, error) {
	q, err := deadNodeQuery()
	if err != nil {
		return "", err
	}
	return "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n" + q + ";\nCOMMIT;\n", nil
}

// checkDeadNodeEvidence requires the evidence that the agent cannot run:
// the abandoned shape's node, revoked with revoked_at set, its current
// certificate and every certificate issued for it expired by the database's
// clock, and no open recovery ticket.
func checkDeadNodeEvidence(ev DeadNodeEvidence, a *AbandonSpec) error {
	b, _ := json.Marshal(ev)
	switch {
	case a == nil || a.DeadNode == nil:
		return errors.New("refusing: the selected installation accepts no dead node form")
	case ev.ID != ReservedNodeID || ev.ID != a.Node:
		return fmt.Errorf("refusing: the dead node evidence names another node: %s", b)
	case ev.State != "Revoked" || ev.RevokedAt == "":
		return fmt.Errorf("refusing: the node is not revoked in the control plane (revoked_at not set): revoke it once via the CP (M5-H7) before planning: %s", b)
	case ev.CertNotAfter == "" || !ev.CertExpired:
		return fmt.Errorf("refusing: the node's certificate has not expired by the database clock, so the dead form is not proven (the agent could still authenticate): %s", b)
	case len(ev.Certificates) == 0 || ev.Unexpired != 0:
		return fmt.Errorf("refusing: a certificate issued for the node has not expired by the database clock: %s", b)
	case ev.RecoveriesOpen != 0:
		return fmt.Errorf("refusing: an open certificate recovery ticket names the node: %s", b)
	case ev.ReadAt == "":
		return fmt.Errorf("refusing: the dead node evidence has no read time: %s", b)
	}
	current := false
	for _, c := range ev.Certificates {
		if !c.Expired || c.NotAfter == "" {
			return fmt.Errorf("refusing: a certificate issued for the node has not expired by the database clock: %s", b)
		}
		current = current || c.Fingerprint == ev.CertFingerprint
	}
	if !current {
		return fmt.Errorf("refusing: the node's current certificate is not among its issued certificates: %s", b)
	}
	return nil
}

// DeadNodeManifest is what plan binds for the dead node form.
type DeadNodeManifest struct {
	Form        string           `json:"form"`
	ActiveState string           `json:"active_state"`
	SubState    string           `json:"sub_state"`
	MainPID     int              `json:"main_pid"`
	Detail      UnitDetail       `json:"unit_detail"`
	Restarts    [2]int           `json:"accepted_n_restarts"`
	Evidence    DeadNodeEvidence `json:"control_plane_evidence"`
}

// deadNodePlan binds the dead node form at plan: the unit exactly in the
// form, and the control plane's evidence read by r4.
func (e *Env) deadNodePlan(ctx context.Context, u UnitState, d UnitDetail, f *DeadNodeForm) (*DeadNodeManifest, error) {
	if !deadNodeUnit(u) || !deadNodeDetail(d, f) {
		b, _ := json.Marshal(d)
		return nil, fmt.Errorf("refusing: the node unit is not in the dead form the abandon mode accepts (failed/failed, MainPID=0, Result=exit-code, ExecMainCode=1, ExecMainStatus=1, NRestarts %d..%d, the exec record held): %s/%s pid %d %s", f.MinRestarts, f.MaxRestarts, u.ActiveState, u.SubState, u.MainPID, b)
	}
	h, err := e.m5Host()
	if err != nil {
		return nil, err
	}
	ev, err := h.DeadNodeState(ctx)
	if err != nil {
		return nil, err
	}
	if err = checkDeadNodeEvidence(ev, m5Abandon()); err != nil {
		return nil, err
	}
	return &DeadNodeManifest{Form: RevokedExitDead, ActiveState: u.ActiveState, SubState: u.SubState, MainPID: u.MainPID, Detail: d, Restarts: [2]int{f.MinRestarts, f.MaxRestarts}, Evidence: ev}, nil
}

// deadNodeConsistent re-checks at apply what plan bound for the dead form.
func deadNodeConsistent(m *Manifest) bool {
	x, f := m.M5, deadNodeForm()
	dn := x.DeadNode
	if f == nil || dn == nil {
		return false
	}
	u := UnitState{ActiveState: dn.ActiveState, SubState: dn.SubState, MainPID: dn.MainPID}
	pu := m.Units[NodeUnit]
	return dn.Form == RevokedExitDead && deadNodeUnit(u) && deadNodeUnit(pu) && dn.Detail == x.NodeDetail && deadNodeDetail(dn.Detail, f) &&
		dn.Restarts == [2]int{f.MinRestarts, f.MaxRestarts} && checkDeadNodeEvidence(dn.Evidence, m5Abandon()) == nil
}

// deadNodeGuard re-checks the dead form before every changing step: the
// unit is still the planned dead form (until r4's node stop began), or the
// form r4's reset-failed leaves (once it began), and so never started since
// plan; and while the database exists the control plane's evidence still
// equals the plan (revoked_at set, every certificate expired).
func (e *Env) deadNodeGuard(ctx context.Context, m *Manifest, sha string) error {
	if m.M5 == nil {
		return nil
	}
	if m.M5.DeadNode == nil {
		return e.deadNodeUnbound(ctx, m, sha)
	}
	dn := m.M5.DeadNode
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	u, err := e.Host.Unit(ctx, NodeUnit)
	if err != nil {
		return err
	}
	d, err := h.UnitDetail(ctx, NodeUnit)
	if err != nil {
		return err
	}
	stopping, _, err := e.readStep(stopStepFor(NodeUnit), "intent", sha)
	if err != nil {
		return err
	}
	stopDone, _, err := e.readStep(stopStepFor(NodeUnit), "done", sha)
	if err != nil {
		return err
	}
	asPlanned := deadNodeUnit(u) && d == dn.Detail
	reset := deadNodeReset(u, d, dn.Detail)
	if !((!stopping && asPlanned) || (stopping && !stopDone && (asPlanned || reset)) || (stopDone && reset)) {
		b, _ := json.Marshal(d)
		return fmt.Errorf("refusing: the dead node unit changed since plan (started, restarted or another exit): %s/%s pid %d %s; stop and escalate", u.ActiveState, u.SubState, u.MainPID, b)
	}
	if m.Database == DatabaseDrop {
		dropping, _, err := e.readStep(stepDatabase, "intent", sha)
		if err != nil {
			return err
		}
		if dropping {
			// 07 dumped the database before 08's intent; the row is gone
			// with it.
			return nil
		}
	}
	ev, err := h.DeadNodeState(ctx)
	if err != nil {
		return err
	}
	if err = checkDeadNodeEvidence(ev, m5Abandon()); err != nil {
		return err
	}
	ev.ReadAt = dn.Evidence.ReadAt
	if !reflect.DeepEqual(ev, dn.Evidence) {
		b, _ := json.Marshal(ev)
		return fmt.Errorf("refusing: the control plane's dead node evidence changed since plan: %s", b)
	}
	return nil
}

// deadNodeUnbound refuses the dead unit form for a plan that bound #472's
// revoked exit under a shape with a dead form (w5-i2): m5NodeUnitAccepted
// accepts failed/failed for the shape, but that plan saw the unit
// inactive/dead after exit 77 (or collected) with revoked.json, so a failed
// unit before r4's node stop means it was started since plan. Once 01 began
// the stop step's own rules apply.
func (e *Env) deadNodeUnbound(ctx context.Context, m *Manifest, sha string) error {
	if deadNodeForm() == nil {
		return nil
	}
	stopping, _, err := e.readStep(stopStepFor(NodeUnit), "intent", sha)
	if err != nil || stopping {
		return err
	}
	u, err := e.Host.Unit(ctx, NodeUnit)
	if err != nil {
		return err
	}
	if deadNodeUnit(u) {
		return fmt.Errorf("refusing: the node unit is %s/%s, but the plan bound #472's revoked exit (%s), not the dead node form: it was started since plan; stop and escalate", u.ActiveState, u.SubState, m.M5.RevokedExit)
	}
	return nil
}

// deadNodeDescription is the allowlist line of the dead form ("" without one).
func deadNodeDescription() string {
	f := deadNodeForm()
	if f == nil {
		return ""
	}
	return fmt.Sprintf("binding: ABANDON %s dead node form (with --revocation revoked, no revoked.json): %s failed/failed MainPID=0 Result=exit-code ExecMainCode=1 ExecMainStatus=1 NRestarts %d..%d with its exec record held; the control plane's node %s Revoked with revoked_at set, its cert_not_after and every node_certificates row expired by clock_timestamp(), no open recovery ticket; re-checked before every changing step (the unit never started since plan; the evidence equal while the database exists)",
		m5Abandon().Name, NodeUnit, f.MinRestarts, f.MaxRestarts, ReservedNodeID)
}
