package enrollment

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Node CA rotation state (OPS-05 K2b, docs/design/authority-key-rotation.md
// §2.2, §2.3, §2.7; migration 0079). One row records the phase; every command
// is a compare-and-set on it under a row lock and moves generation forward by
// one. No timer moves a rotation: each command checks the precondition of the
// next phase and refuses with a typed error if it is not met.
//
// Phases: steady is R0 (and R4 again after retire), staged is R1, cut_over is
// R2. R3 is not stored: it is the drain predicate read by retire. Cut-over
// (K3, owner decision 2026-12-05 K4 Q7) is refused until every non-revoked
// node reports the successor CA as an active member of its trust set
// (nodepki.NodeCATrustReport, heartbeat capability node_ca_trust), except
// nodes the administrator names as exclusions; the exclusions are recorded
// with the cut-over (migration 0097) and in its audit events.
const (
	NodeCAPhaseSteady  = "steady"
	NodeCAPhaseStaged  = "staged"
	NodeCAPhaseCutOver = "cut_over"
)

// NodeCAPhases is the closed phase set, in order.
var NodeCAPhases = []string{NodeCAPhaseSteady, NodeCAPhaseStaged, NodeCAPhaseCutOver}

// NodeCARotationError is a typed refusal of a rotation command. Reason is a
// stable machine-readable token; the HTTP API returns it as the error code.
type NodeCARotationError struct{ Reason string }

func (e *NodeCARotationError) Error() string { return "node CA rotation refused: " + e.Reason }

func rotationRefusal(reason string) error { return &NodeCARotationError{Reason: reason} }

var (
	// ErrNodeCAPhase: the command does not apply to the current phase, or
	// names a CA other than the one the phase records.
	ErrNodeCAPhase = rotationRefusal("rotation_phase_conflict")
	// ErrNodeCAVerifyNotLoaded: stage names a CA that is not this control
	// plane's verify-only CA. Restart with it in node_ca_verify_cert_files.
	ErrNodeCAVerifyNotLoaded = rotationRefusal("verify_ca_not_loaded")
	// ErrNodeCAVerifyHasCertificates: the verify-only CA already signed a
	// node certificate (usable or not), so it is a predecessor, not a
	// successor.
	ErrNodeCAVerifyHasCertificates = rotationRefusal("verify_ca_has_certificates")
	// ErrNodeCAUnattributed: a usable certificate has no issuer_sha256
	// (issued before migration 0076). It clears within an hour of the
	// upgrade, as every online node re-issues.
	ErrNodeCAUnattributed = rotationRefusal("unattributed_certificates")
	// ErrNodeCAStillLoaded: retire names a CA (or a CA with the key of one)
	// that this control plane still loads as active or verify-only. Restart
	// without it first.
	ErrNodeCAStillLoaded = rotationRefusal("ca_still_loaded")
	// ErrNodeCANotDrained: a non-revoked node still holds a usable
	// certificate under the CA being retired (the R3 predicate).
	ErrNodeCANotDrained = rotationRefusal("ca_not_drained")
	// ErrNodeCARetired: the CA's key is already retired.
	ErrNodeCARetired = rotationRefusal("ca_retired")
	// ErrNodeCANodesNotReady: cut-over found a non-revoked node, not named
	// as an exclusion, whose latest trust report does not list the
	// successor CA as active (design §2.6, Q7). status lists them.
	ErrNodeCANodesNotReady = rotationRefusal("nodes_not_ready")
	// ErrNodeCAExclusionUnknown: an exclusion names no non-revoked node.
	ErrNodeCAExclusionUnknown = rotationRefusal("exclusion_unknown_node")
	// ErrNodeCAActiveNotSource: cut-over runs on a control plane whose
	// active CA is not the rotation's source, or whose verify-only CAs do
	// not include the successor (restart with the staged configuration).
	ErrNodeCAActiveNotSource = rotationRefusal("active_ca_not_source")
	// ErrNodeCATrustUnknown: the store was built without the loaded trust
	// set, so it cannot check a rotation precondition.
	ErrNodeCATrustUnknown = rotationRefusal("trust_set_unknown")
)

// Is matches two rotation refusals with the same reason.
func (e *NodeCARotationError) Is(target error) bool {
	t, ok := target.(*NodeCARotationError)
	return ok && t.Reason == e.Reason
}

// NodeCAIdentityView is a CA identity as hex.
type NodeCAIdentityView struct {
	CertSHA256 string `json:"ca_sha256"`
	SPKISHA256 string `json:"spki_sha256"`
}

func identityView(id nodepki.CAIdentity) NodeCAIdentityView {
	return NodeCAIdentityView{CertSHA256: hex.EncodeToString(id.CertSHA256[:]), SPKISHA256: hex.EncodeToString(id.SPKISHA256[:])}
}

// NodeCAIssuerCount is the usable certificates of non-revoked nodes under one
// issuer. Issuer is "" for certificates with no issuer_sha256.
type NodeCAIssuerCount struct {
	Issuer       string `json:"issuer_sha256"`
	Certificates int64  `json:"usable_certificates"`
	Nodes        int64  `json:"nodes"`
	Loaded       string `json:"loaded"`
}

// NodeCARetiredView is one retired CA.
type NodeCARetiredView struct {
	NodeCAIdentityView
	RetiredAt  time.Time `json:"retired_at"`
	RetiredBy  string    `json:"retired_by"`
	Generation int64     `json:"generation"`
}

// NodeCARotationStatus is the read-only rotation view.
type NodeCARotationStatus struct {
	// RotationDue covers all authority keys retained during takeover.
	RotationDue bool                 `json:"rotation_due,omitempty"`
	Phase       string               `json:"phase"`
	Generation  int64                `json:"generation"`
	From        *NodeCAIdentityView  `json:"from,omitempty"`
	To          *NodeCAIdentityView  `json:"to,omitempty"`
	StagedAt    *time.Time           `json:"staged_at,omitempty"`
	StagedBy    string               `json:"staged_by,omitempty"`
	CutOverAt   *time.Time           `json:"cut_over_at,omitempty"`
	CutOverBy   string               `json:"cut_over_by,omitempty"`
	UpdatedAt   time.Time            `json:"updated_at"`
	Active      *NodeCAIdentityView  `json:"active,omitempty"`
	VerifyOnly  []NodeCAIdentityView `json:"verify_only"`
	// ByIssuer counts usable certificates of non-revoked nodes by
	// issuer_sha256, at most maxIssuerRows rows (most certificates first).
	ByIssuer          []NodeCAIssuerCount `json:"by_issuer"`
	ByIssuerTruncated bool                `json:"by_issuer_truncated"`
	// Retired is the newest maxRetiredRows retired CAs.
	Retired          []NodeCARetiredView `json:"retired"`
	RetiredTruncated bool                `json:"retired_truncated"`
	// Excluded is the exclusions recorded with the cut-over (cut_over only).
	Excluded []string `json:"excluded"`
	// Readiness is the trust-report readiness of the successor CA (staged
	// and cut_over only).
	Readiness *NodeCAReadiness `json:"readiness,omitempty"`
}

// NodeCAReadiness counts the non-revoked nodes by their latest node_ca_trust
// report of the successor CA (design §2.4 "Reporting", §2.6).
type NodeCAReadiness struct {
	Nodes int64 `json:"nodes"`
	Ready int64 `json:"ready"`
	// Laggards are the first maxLaggardRows nodes that are not ready, by
	// node ID, with why.
	Laggards          []NodeCALaggard `json:"laggards"`
	LaggardsTruncated bool            `json:"laggards_truncated"`
}

// NodeCALaggard is a node that does not report the successor CA as active.
// Reason is "no_report" (no node_ca_trust capability, for example a pre-K3
// agent), "unknown_report" (a report version this release does not read, or
// one it cannot parse) or "not_trusted" (a report without the successor CA
// as an active member).
type NodeCALaggard struct {
	NodeID string `json:"node_id"`
	Reason string `json:"reason"`
}

const (
	maxIssuerRows  = 16
	maxRetiredRows = 32
	maxLaggardRows = 64
	// MaxNodeCAExclusions bounds the exclusions of one cut-over (0097).
	MaxNodeCAExclusions = 256
)

// laggardReason classifies one node's stored node_ca_trust report against
// the successor CA. "" means ready.
func laggardReason(raw []byte, to nodepki.CAIdentity) string {
	if raw == nil {
		return "no_report"
	}
	r, err := nodepki.ParseNodeCATrustReport(raw)
	if err != nil {
		return "unknown_report"
	}
	if !r.Trusts(to) {
		return "not_trusted"
	}
	return ""
}

// readiness reads every non-revoked node's latest trust report. The report
// is the heartbeat capability the node sent last, so a node that reported
// the successor and later reported a set without it is not ready.
func readiness(ctx context.Context, tx *sql.Tx, to nodepki.CAIdentity) (NodeCAReadiness, map[string]string, error) {
	r := NodeCAReadiness{Laggards: []NodeCALaggard{}}
	laggards := map[string]string{}
	rows, err := tx.QueryContext(ctx, `SELECT id,capabilities->'`+nodepki.NodeCATrustCapability+`' FROM nodes WHERE revoked_at IS NULL ORDER BY id`)
	if err != nil {
		return r, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var raw []byte
		if err = rows.Scan(&id, &raw); err != nil {
			return r, nil, err
		}
		r.Nodes++
		if reason := laggardReason(raw, to); reason != "" {
			laggards[id] = reason
			if len(r.Laggards) < maxLaggardRows {
				r.Laggards = append(r.Laggards, NodeCALaggard{NodeID: id, Reason: reason})
			} else {
				r.LaggardsTruncated = true
			}
			continue
		}
		r.Ready++
	}
	return r, laggards, rows.Err()
}

func identityFromRow(ca, spki []byte) nodepki.CAIdentity {
	var id nodepki.CAIdentity
	copy(id.CertSHA256[:], ca)
	copy(id.SPKISHA256[:], spki)
	return id
}

// usableCertificate is the R3 predicate (design §2.2): a certificate of a
// non-revoked node that still authenticates (internal/enrollment/rotation.go).
const usableCertificate = `n.revoked_at IS NULL AND c.not_after>clock_timestamp() AND (c.status='active' OR (c.status='overlap' AND c.overlap_until>clock_timestamp()))`

// NodeCATrust is the loaded node CA trust set of this control plane.
type NodeCATrust struct {
	Active     nodepki.CAIdentity
	VerifyOnly []nodepki.CAIdentity
}

// SetNodeCATrust records the control plane's loaded node CA trust set. The
// rotation commands check their preconditions against it.
func (s *Store) SetNodeCATrust(t NodeCATrust) {
	c := t
	c.VerifyOnly = append([]nodepki.CAIdentity(nil), t.VerifyOnly...)
	s.trust = &c
}

// SetAuthorityRotationDue copies the validated takeover warning before
// serving requests. CA phase changes alone cannot clear this warning.
// It never participates in issuance, trust or rotation decisions.
func (s *Store) SetAuthorityRotationDue(due bool) { s.authorityRotationDue = due }

// OnNodeCARotationPhase registers a callback run after every committed phase
// change and after a status read, with the current phase (the rotation-stage
// metric).
func (s *Store) OnNodeCARotationPhase(f func(phase string)) { s.onPhase = f }

func (s *Store) notePhase(phase string) {
	if s.onPhase != nil {
		s.onPhase(phase)
	}
}

// RetiredNodeCAKeys returns which of the given CA identities have a retired
// key (by SPKI). The control plane refuses to start when any of its loaded
// CAs, active or verify-only, is retired.
func RetiredNodeCAKeys(ctx context.Context, db *sql.DB, ids []nodepki.CAIdentity) ([]nodepki.CAIdentity, error) {
	var out []nodepki.CAIdentity
	for _, id := range ids {
		var found bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM node_ca_retired WHERE spki_sha256=$1)`, id.SPKISHA256[:]).Scan(&found); err != nil {
			return nil, err
		}
		if found {
			out = append(out, id)
		}
	}
	return out, nil
}

// NodeCARotationPhase reads the current phase.
func NodeCARotationPhase(ctx context.Context, db *sql.DB) (string, error) {
	var phase string
	err := db.QueryRowContext(ctx, `SELECT phase FROM node_ca_rotation WHERE id=1`).Scan(&phase)
	return phase, err
}

type rotationRow struct {
	phase               string
	generation          int64
	fromCA, fromSPKI    []byte
	toCA, toSPKI        []byte
	stagedAt, cutOverAt sql.NullTime
	stagedBy, cutOverBy sql.NullString
	updatedAt           time.Time
	excluded            []string
}

func readRotation(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, lock bool) (rotationRow, error) {
	var r rotationRow
	query := `SELECT phase,generation,from_ca_sha256,from_spki_sha256,to_ca_sha256,to_spki_sha256,staged_at,staged_by,cut_over_at,cut_over_by,updated_at,to_jsonb(cut_over_excluded) FROM node_ca_rotation WHERE id=1`
	if lock {
		query += ` FOR UPDATE`
	}
	var excluded []byte
	err := q.QueryRowContext(ctx, query).Scan(&r.phase, &r.generation, &r.fromCA, &r.fromSPKI, &r.toCA, &r.toSPKI, &r.stagedAt, &r.stagedBy, &r.cutOverAt, &r.cutOverBy, &r.updatedAt, &excluded)
	if err == nil && excluded != nil && json.Unmarshal(excluded, &r.excluded) != nil {
		err = errors.New("invalid node CA cut-over exclusions")
	}
	return r, err
}

func viewOf(ca, spki []byte) *NodeCAIdentityView {
	if ca == nil {
		return nil
	}
	return &NodeCAIdentityView{CertSHA256: hex.EncodeToString(ca), SPKISHA256: hex.EncodeToString(spki)}
}

// NodeCARotationStatus returns the rotation view. Administrators only.
func (s *Store) NodeCARotationStatus(ctx context.Context, actor string) (NodeCARotationStatus, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return NodeCARotationStatus{}, err
	}
	st, err := s.statusIn(ctx, tx)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	if err = tx.Commit(); err != nil {
		return NodeCARotationStatus{}, err
	}
	s.notePhase(st.Phase)
	return st, nil
}

func (s *Store) statusIn(ctx context.Context, tx *sql.Tx) (NodeCARotationStatus, error) {
	r, err := readRotation(ctx, tx, false)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	st := NodeCARotationStatus{RotationDue: s.authorityRotationDue, Phase: r.phase, Generation: r.generation, From: viewOf(r.fromCA, r.fromSPKI), To: viewOf(r.toCA, r.toSPKI), StagedBy: r.stagedBy.String, CutOverBy: r.cutOverBy.String, UpdatedAt: r.updatedAt, VerifyOnly: []NodeCAIdentityView{}, ByIssuer: []NodeCAIssuerCount{}, Retired: []NodeCARetiredView{}}
	if r.stagedAt.Valid {
		st.StagedAt = &r.stagedAt.Time
	}
	if r.cutOverAt.Valid {
		st.CutOverAt = &r.cutOverAt.Time
	}
	if r.phase == NodeCAPhaseCutOver {
		st.Excluded = append([]string{}, r.excluded...)
	}
	if r.phase == NodeCAPhaseStaged || r.phase == NodeCAPhaseCutOver {
		ready, _, err := readiness(ctx, tx, identityFromRow(r.toCA, r.toSPKI))
		if err != nil {
			return NodeCARotationStatus{}, err
		}
		st.Readiness = &ready
	}
	if s.trust != nil {
		a := identityView(s.trust.Active)
		st.Active = &a
		for _, v := range s.trust.VerifyOnly {
			st.VerifyOnly = append(st.VerifyOnly, identityView(v))
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT c.issuer_sha256,count(*),count(DISTINCT c.node_id) FROM node_certificates c JOIN nodes n ON n.id=c.node_id WHERE `+usableCertificate+` GROUP BY c.issuer_sha256 ORDER BY count(*) DESC,c.issuer_sha256 NULLS FIRST LIMIT $1`, maxIssuerRows+1)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	for rows.Next() {
		var issuer []byte
		var c NodeCAIssuerCount
		if err = rows.Scan(&issuer, &c.Certificates, &c.Nodes); err != nil {
			rows.Close()
			return NodeCARotationStatus{}, err
		}
		c.Issuer = hex.EncodeToString(issuer)
		c.Loaded = s.loadedRole(issuer)
		st.ByIssuer = append(st.ByIssuer, c)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return NodeCARotationStatus{}, err
	}
	if len(st.ByIssuer) > maxIssuerRows {
		st.ByIssuer, st.ByIssuerTruncated = st.ByIssuer[:maxIssuerRows], true
	}
	rows, err = tx.QueryContext(ctx, `SELECT ca_sha256,spki_sha256,retired_at,retired_by,generation FROM node_ca_retired ORDER BY generation DESC,spki_sha256 LIMIT $1`, maxRetiredRows+1)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	for rows.Next() {
		var ca, spki []byte
		var v NodeCARetiredView
		if err = rows.Scan(&ca, &spki, &v.RetiredAt, &v.RetiredBy, &v.Generation); err != nil {
			rows.Close()
			return NodeCARotationStatus{}, err
		}
		v.NodeCAIdentityView = *viewOf(ca, spki)
		st.Retired = append(st.Retired, v)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return NodeCARotationStatus{}, err
	}
	if len(st.Retired) > maxRetiredRows {
		st.Retired, st.RetiredTruncated = st.Retired[:maxRetiredRows], true
	}
	return st, nil
}

// loadedRole names the loaded role of an issuer_sha256: "active",
// "verify_only", "none", or "unknown" for a NULL issuer.
func (s *Store) loadedRole(issuer []byte) string {
	switch {
	case issuer == nil:
		return "unknown"
	case s.trust == nil:
		return "none"
	case bytes.Equal(issuer, s.trust.Active.CertSHA256[:]):
		return "active"
	}
	for _, v := range s.trust.VerifyOnly {
		if bytes.Equal(issuer, v.CertSHA256[:]) {
			return "verify_only"
		}
	}
	return "none"
}

func usableCount(ctx context.Context, tx *sql.Tx, issuer []byte) (int64, error) {
	var n int64
	var err error
	if issuer == nil {
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM node_certificates c JOIN nodes n ON n.id=c.node_id WHERE c.issuer_sha256 IS NULL AND `+usableCertificate).Scan(&n)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM node_certificates c JOIN nodes n ON n.id=c.node_id WHERE c.issuer_sha256=$1 AND `+usableCertificate, issuer).Scan(&n)
	}
	return n, err
}

func retiredKey(ctx context.Context, tx *sql.Tx, spki []byte) (bool, error) {
	var found bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM node_ca_retired WHERE spki_sha256=$1)`, spki).Scan(&found)
	return found, err
}

func (s *Store) beginRotation(ctx context.Context, actor string) (*sql.Tx, rotationRow, error) {
	if !text(actor, 128) {
		return nil, rotationRow{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, rotationRow{}, err
	}
	if err = admin(ctx, tx, actor); err != nil {
		tx.Rollback()
		return nil, rotationRow{}, err
	}
	if s.trust == nil {
		tx.Rollback()
		return nil, rotationRow{}, ErrNodeCATrustUnknown
	}
	r, err := readRotation(ctx, tx, true)
	if err != nil {
		tx.Rollback()
		return nil, rotationRow{}, err
	}
	return tx, r, nil
}

func (s *Store) finishRotation(ctx context.Context, tx *sql.Tx) (NodeCARotationStatus, error) {
	st, err := s.statusIn(ctx, tx)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	if err = tx.Commit(); err != nil {
		return NodeCARotationStatus{}, err
	}
	s.notePhase(st.Phase)
	return st, nil
}

// finishAudited reads the new state, then appends the command's audit event
// and commits (SEC-07, design §6.1): the event is atomic with the state
// change, and RecordAndCommit is the last call on tx.
func (s *Store) finishAudited(ctx context.Context, tx *sql.Tx, event audit.Event) (NodeCARotationStatus, error) {
	st, err := s.statusIn(ctx, tx)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	if err = audit.RecordAndCommit(ctx, tx, event); err != nil {
		return NodeCARotationStatus{}, err
	}
	s.notePhase(st.Phase)
	return st, nil
}

// StageNodeCA moves steady (R0) to staged (R1): it records the active CA as
// the rotation's source and the loaded verify-only CA, named by the SHA-256
// of its certificate DER, as its successor. Repeating a stage that already
// succeeded for the same CA returns the current state.
func (s *Store) StageNodeCA(ctx context.Context, actor, verifyCASHA256 string) (NodeCARotationStatus, error) {
	tx, r, err := s.beginRotation(ctx, actor)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	defer tx.Rollback()
	want, err := hex.DecodeString(verifyCASHA256)
	if err != nil || len(want) != 32 || hex.EncodeToString(want) != verifyCASHA256 {
		return NodeCARotationStatus{}, ErrInvalid
	}
	if r.phase == NodeCAPhaseStaged && bytes.Equal(r.toCA, want) && bytes.Equal(r.fromCA, s.trust.Active.CertSHA256[:]) {
		return s.finishRotation(ctx, tx)
	}
	if r.phase != NodeCAPhaseSteady {
		return NodeCARotationStatus{}, ErrNodeCAPhase
	}
	var to *nodepki.CAIdentity
	for i := range s.trust.VerifyOnly {
		if bytes.Equal(s.trust.VerifyOnly[i].CertSHA256[:], want) {
			to = &s.trust.VerifyOnly[i]
		}
	}
	if to == nil {
		return NodeCARotationStatus{}, ErrNodeCAVerifyNotLoaded
	}
	from := s.trust.Active
	for _, k := range [][]byte{from.SPKISHA256[:], to.SPKISHA256[:]} {
		retired, err := retiredKey(ctx, tx, k)
		if err != nil {
			return NodeCARotationStatus{}, err
		}
		if retired {
			return NodeCARotationStatus{}, ErrNodeCARetired
		}
	}
	// A successor has never signed: only the active CA issues, and
	// node_certificates rows are never deleted. Any row under it, usable,
	// expired, retired or of a revoked node, makes it a predecessor, so a
	// drained old CA cannot be staged as the successor.
	var signed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM node_certificates WHERE issuer_sha256=$1)`, to.CertSHA256[:]).Scan(&signed); err != nil {
		return NodeCARotationStatus{}, err
	} else if signed {
		return NodeCARotationStatus{}, ErrNodeCAVerifyHasCertificates
	}
	if n, err := usableCount(ctx, tx, nil); err != nil {
		return NodeCARotationStatus{}, err
	} else if n > 0 {
		return NodeCARotationStatus{}, ErrNodeCAUnattributed
	}
	if _, err = tx.ExecContext(ctx, `UPDATE node_ca_rotation SET phase='staged',generation=generation+1,from_ca_sha256=$1,from_spki_sha256=$2,to_ca_sha256=$3,to_spki_sha256=$4,staged_at=clock_timestamp(),staged_by=$5,updated_at=clock_timestamp() WHERE id=1 AND generation=$6`, from.CertSHA256[:], from.SPKISHA256[:], to.CertSHA256[:], to.SPKISHA256[:], actor, r.generation); err != nil {
		return NodeCARotationStatus{}, err
	}
	return s.finishAudited(ctx, tx, audit.Admin(actor, "authority.node_ca.stage", audit.OutcomeSucceeded).Target("", hexID(to.CertSHA256)).With(
		"generation", r.generation+1,
		"from_ca_sha256", hexID(from.CertSHA256), "from_spki_sha256", hexID(from.SPKISHA256),
		"to_ca_sha256", hexID(to.CertSHA256), "to_spki_sha256", hexID(to.SPKISHA256)))
}

// CutOverNodeCA moves staged (R1) to cut_over (R2), design §2.2, §2.6,
// §2.7. fromCASHA256 and toCASHA256 must name the rotation's source and
// successor (SHA-256 of each certificate's DER), as status shows them. The
// control plane must still run the staged configuration: the source CA
// active and the successor verify-only. Every non-revoked node must report
// the successor CA as an active member of its trust set in its latest
// heartbeat, except the nodes in exclude, which must be non-revoked nodes;
// they are recorded with the cut-over as accepted losses (owner decision
// 2026-12-05, K4 Q7). The command only records the cut-over: the operator
// then restarts the control plane with the successor as the active CA and
// the source as verify-only, and startup refuses that swapped configuration
// unless the cut-over is recorded (cmd/control-plane node_ca_rotation.go).
//
// Repeating a cut-over that succeeded, with the same CAs and exclusions,
// returns the current state.
func (s *Store) CutOverNodeCA(ctx context.Context, actor, fromCASHA256, toCASHA256 string, exclude []string) (NodeCARotationStatus, error) {
	tx, r, err := s.beginRotation(ctx, actor)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	defer tx.Rollback()
	from, err1 := hex.DecodeString(fromCASHA256)
	to, err2 := hex.DecodeString(toCASHA256)
	if err1 != nil || err2 != nil || len(from) != 32 || len(to) != 32 || hex.EncodeToString(from) != fromCASHA256 || hex.EncodeToString(to) != toCASHA256 || len(exclude) > MaxNodeCAExclusions {
		return NodeCARotationStatus{}, ErrInvalid
	}
	excluded := append([]string{}, exclude...)
	slices.Sort(excluded)
	excluded = slices.Compact(excluded)
	for _, id := range excluded {
		b, e := hex.DecodeString(id)
		if e != nil || len(b) != 16 || hex.EncodeToString(b) != id {
			return NodeCARotationStatus{}, ErrInvalid
		}
	}
	if len(excluded) != len(exclude) {
		// A repeated exclusion is a typo, not a second loss.
		return NodeCARotationStatus{}, ErrInvalid
	}
	if r.phase == NodeCAPhaseCutOver && bytes.Equal(r.fromCA, from) && bytes.Equal(r.toCA, to) && slices.Equal(r.excluded, excluded) {
		return s.finishRotation(ctx, tx)
	}
	if r.phase != NodeCAPhaseStaged || !bytes.Equal(r.fromCA, from) || !bytes.Equal(r.toCA, to) {
		return NodeCARotationStatus{}, ErrNodeCAPhase
	}
	if s.trust.Active.CertSHA256 != [32]byte(r.fromCA) || !slices.ContainsFunc(s.trust.VerifyOnly, func(v nodepki.CAIdentity) bool { return v.CertSHA256 == [32]byte(r.toCA) }) {
		return NodeCARotationStatus{}, ErrNodeCAActiveNotSource
	}
	toID := identityFromRow(r.toCA, r.toSPKI)
	if retired, err := retiredKey(ctx, tx, toID.SPKISHA256[:]); err != nil {
		return NodeCARotationStatus{}, err
	} else if retired {
		return NodeCARotationStatus{}, ErrNodeCARetired
	}
	ready, laggards, err := readiness(ctx, tx, toID)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	for _, id := range excluded {
		var found bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1 AND revoked_at IS NULL)`, id).Scan(&found); err != nil {
			return NodeCARotationStatus{}, err
		}
		if !found {
			return NodeCARotationStatus{}, ErrNodeCAExclusionUnknown
		}
	}
	for id := range laggards {
		if _, ok := slices.BinarySearch(excluded, id); !ok {
			return NodeCARotationStatus{}, ErrNodeCANodesNotReady
		}
	}
	generation := r.generation + 1
	if _, err = tx.ExecContext(ctx, `UPDATE node_ca_rotation SET phase='cut_over',generation=$1,cut_over_at=clock_timestamp(),cut_over_by=$2,cut_over_excluded=$3::text[],updated_at=clock_timestamp() WHERE id=1 AND generation=$4`, generation, actor, excluded, r.generation); err != nil {
		return NodeCARotationStatus{}, err
	}
	fromID := identityFromRow(r.fromCA, r.fromSPKI)
	events := []audit.Event{audit.Admin(actor, "authority.node_ca.cutover", audit.OutcomeSucceeded).Target("", hexID(toID.CertSHA256)).With(
		"generation", generation,
		"from_ca_sha256", hexID(fromID.CertSHA256), "from_spki_sha256", hexID(fromID.SPKISHA256),
		"to_ca_sha256", hexID(toID.CertSHA256), "to_spki_sha256", hexID(toID.SPKISHA256),
		"nodes", ready.Nodes, "ready_nodes", ready.Ready, "excluded_nodes", len(excluded))}
	// One event per excluded node names it (design §2.6: excluded nodes are
	// listed in the audit record), atomic with the cut-over.
	for _, id := range excluded {
		reason := laggards[id]
		if reason == "" {
			reason = "ready"
		}
		events = append(events, audit.Admin(actor, "authority.node_ca.cutover_exclusion", audit.OutcomeSucceeded).Target("", id).With(
			"generation", generation, "to_ca_sha256", hexID(toID.CertSHA256), "report", reason))
	}
	st, err := s.statusIn(ctx, tx)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	if err = audit.RecordAndCommit(ctx, tx, events...); err != nil {
		return NodeCARotationStatus{}, err
	}
	s.notePhase(st.Phase)
	return st, nil
}

// ErrNodeCACutoverNotRecorded and ErrNodeCASourceNotActive are the startup
// refusals of CheckNodeCARotationConfiguration.
var (
	ErrNodeCACutoverNotRecorded = errors.New("node CA configuration has the staged successor as the active CA, but no cut-over is recorded; run shapebox user node-ca-rotation cutover with the staged configuration first")
	ErrNodeCANotInRotation      = errors.New("node CA configuration has an active CA that is neither the rotation's source nor, after cut-over, its successor; restart with the rotation's configuration or retire the staged CA to abandon it")
)

// CheckNodeCARotationConfiguration is the startup rule of the rotation phase
// for the active CA (design §2.7: the CP refuses to start with a swapped
// configuration unless the cut-over is recorded):
//
//   - steady: any active CA (retired keys are refused separately);
//   - staged: the active CA must be the rotation's source;
//   - cut_over: the active CA must be the source (the restart after the
//     cut-over has not happened yet) or the successor.
//
// CAs are compared by key (SPKI), so a re-signed CA is the same CA here.
func CheckNodeCARotationConfiguration(ctx context.Context, db *sql.DB, active nodepki.CAIdentity) error {
	r, err := readRotation(ctx, db, false)
	if err != nil {
		return err
	}
	switch r.phase {
	case NodeCAPhaseStaged:
		if bytes.Equal(active.SPKISHA256[:], r.fromSPKI) {
			return nil
		}
		if bytes.Equal(active.SPKISHA256[:], r.toSPKI) {
			return ErrNodeCACutoverNotRecorded
		}
		return ErrNodeCANotInRotation
	case NodeCAPhaseCutOver:
		if bytes.Equal(active.SPKISHA256[:], r.fromSPKI) || bytes.Equal(active.SPKISHA256[:], r.toSPKI) {
			return nil
		}
		return ErrNodeCANotInRotation
	}
	return nil
}

// RetireNodeCA records a node CA's key as retired, from its certificate
// (public, one PEM block). The control plane never loads a retired CA again,
// as active or verify-only. The CA must not be loaded now (the control plane
// was restarted without it), and no non-revoked node may hold a usable
// certificate it issued (the R3 predicate) or one with no issuer_sha256.
//
//   - steady: retires any CA that is not loaded, for example the old CA of
//     the interim replacement (docs/runbooks/node-ca-replacement.md);
//   - staged: only the staged successor; this abandons the rotation and
//     returns to steady;
//   - cut_over: only the rotation's source CA; this finishes the rotation
//     (R3 to R4) and returns to steady.
//
// Retiring a CA that is already retired, in steady, returns the current
// state.
func (s *Store) RetireNodeCA(ctx context.Context, actor string, caPEM []byte) (NodeCARotationStatus, error) {
	tx, r, err := s.beginRotation(ctx, actor)
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	defer tx.Rollback()
	if len(caPEM) == 0 || len(caPEM) > nodepki.MaxPEMBytes {
		return NodeCARotationStatus{}, ErrInvalid
	}
	cert, err := nodepki.ParseCA(caPEM)
	if err != nil {
		return NodeCARotationStatus{}, ErrInvalid
	}
	id, err := nodepki.IdentityOf(cert)
	if err != nil {
		return NodeCARotationStatus{}, ErrInvalid
	}
	for _, loaded := range append([]nodepki.CAIdentity{s.trust.Active}, s.trust.VerifyOnly...) {
		if loaded.CertSHA256 == id.CertSHA256 || loaded.SPKISHA256 == id.SPKISHA256 {
			return NodeCARotationStatus{}, ErrNodeCAStillLoaded
		}
	}
	retired, err := retiredKey(ctx, tx, id.SPKISHA256[:])
	if err != nil {
		return NodeCARotationStatus{}, err
	}
	switch r.phase {
	case NodeCAPhaseSteady:
		if retired {
			return s.finishRotation(ctx, tx)
		}
	case NodeCAPhaseStaged:
		if !bytes.Equal(r.toSPKI, id.SPKISHA256[:]) {
			return NodeCARotationStatus{}, ErrNodeCAPhase
		}
	case NodeCAPhaseCutOver:
		if !bytes.Equal(r.fromSPKI, id.SPKISHA256[:]) {
			return NodeCARotationStatus{}, ErrNodeCAPhase
		}
	default:
		return NodeCARotationStatus{}, ErrNodeCAPhase
	}
	if retired {
		return NodeCARotationStatus{}, ErrNodeCARetired
	}
	if n, err := usableCount(ctx, tx, id.CertSHA256[:]); err != nil {
		return NodeCARotationStatus{}, err
	} else if n > 0 {
		return NodeCARotationStatus{}, ErrNodeCANotDrained
	}
	if n, err := usableCount(ctx, tx, nil); err != nil {
		return NodeCARotationStatus{}, err
	} else if n > 0 {
		return NodeCARotationStatus{}, ErrNodeCAUnattributed
	}
	generation := r.generation + 1
	if _, err = tx.ExecContext(ctx, `INSERT INTO node_ca_retired(spki_sha256,ca_sha256,retired_at,retired_by,generation) VALUES($1,$2,clock_timestamp(),$3,$4)`, id.SPKISHA256[:], id.CertSHA256[:], actor, generation); err != nil {
		return NodeCARotationStatus{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE node_ca_rotation SET phase='steady',generation=$1,from_ca_sha256=NULL,from_spki_sha256=NULL,to_ca_sha256=NULL,to_spki_sha256=NULL,staged_at=NULL,staged_by=NULL,cut_over_at=NULL,cut_over_by=NULL,cut_over_excluded=NULL,updated_at=clock_timestamp() WHERE id=1 AND generation=$2`, generation, r.generation); err != nil {
		return NodeCARotationStatus{}, err
	}
	return s.finishAudited(ctx, tx, audit.Admin(actor, "authority.node_ca.retire", audit.OutcomeSucceeded).Target("", hexID(id.CertSHA256)).With(
		"generation", generation, "previous_phase", r.phase,
		"ca_sha256", hexID(id.CertSHA256), "spki_sha256", hexID(id.SPKISHA256)))
}

func hexID(b [32]byte) string { return hex.EncodeToString(b[:]) }
