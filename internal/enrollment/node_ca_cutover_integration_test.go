//go:build integration

package enrollment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// OPS-05 K2b cut-over with K3 (docs/design/authority-key-rotation.md §2.2,
// §2.4 "Reporting", §2.6, §2.7; owner decision 2026-12-05 K4 Q7): the
// control plane refuses cut-over until every non-revoked node reports the
// successor CA as an active member of its trust set, except named
// exclusions, which are recorded with the cut-over.

// trustCaps is a heartbeat capability object with a node_ca_trust report of
// the given members (role, CA).
func trustCaps(t *testing.T, members ...any) json.RawMessage {
	t.Helper()
	set := &nodepki.NodeTrust{Format: nodepki.NodeTrustFormat2}
	for i := 0; i < len(members); i += 2 {
		ca := members[i+1].(rotationCA)
		cert, err := nodepki.ParseCA(ca.pem)
		if err != nil {
			t.Fatal(err)
		}
		set.Members = append(set.Members, nodepki.NodeTrustMember{Role: members[i].(string), Certificate: cert, ID: ca.id})
	}
	report := set.Report(sha256.Sum256(set.Encode()), nil)
	raw, err := json.Marshal(map[string]any{"os": "linux", nodepki.NodeCATrustCapability: report})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func heartbeat(t *testing.T, s *Store, ctx context.Context, id Identity, seq int64, caps json.RawMessage) error {
	t.Helper()
	_, err := s.Heartbeat(ctx, leaf(t, id), seq, caps)
	return err
}

func laggardsOf(st NodeCARotationStatus) map[string]string {
	out := map[string]string{}
	if st.Readiness != nil {
		for _, l := range st.Readiness.Laggards {
			out[l.NodeID] = l.Reason
		}
	}
	return out
}

func TestNodeCACutoverRequiresEveryNodeOrExclusion(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2, c3 := newRotationCA(t), newRotationCA(t), newRotationCA(t)
	s := restart(t, db, c1, c2.pem)
	a, b, c, d := enrollNode(t, s, ctx, "cut-a"), enrollNode(t, s, ctx, "cut-b"), enrollNode(t, s, ctx, "cut-c"), enrollNode(t, s, ctx, "cut-d")
	if err := s.Revoke(ctx, "admin", d.NodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StageNodeCA(ctx, "admin", hexID(c2.id.CertSHA256)); err != nil {
		t.Fatal(err)
	}
	from, to := hexID(c1.id.CertSHA256), hexID(c2.id.CertSHA256)

	// Staged, no reports: every non-revoked node lags (the revoked one is
	// not counted).
	st, err := s.NodeCARotationStatus(ctx, "admin")
	if err != nil || st.Readiness == nil || st.Readiness.Nodes != 3 || st.Readiness.Ready != 0 || len(st.Readiness.Laggards) != 3 || laggardsOf(st)[a.NodeID] != "no_report" {
		t.Fatalf("staged readiness %+v %v", st.Readiness, err)
	}

	// Reports. A trusts C2 (active), then reports a set without it, then
	// with it again: only the latest report counts. B holds C2 only as
	// recovery_only. C sends a report version this release does not read:
	// stored, not ready, heartbeat accepted.
	if err = heartbeat(t, s, ctx, a, 1, trustCaps(t, "active", c1, "active", c2)); err != nil {
		t.Fatal(err)
	}
	if err = heartbeat(t, s, ctx, a, 2, trustCaps(t, "active", c1)); err != nil {
		t.Fatal(err)
	}
	if st, _ = s.NodeCARotationStatus(ctx, "admin"); laggardsOf(st)[a.NodeID] != "not_trusted" {
		t.Fatalf("latest report not used: %+v", st.Readiness)
	}
	if err = heartbeat(t, s, ctx, a, 3, trustCaps(t, "active", c1, "active", c2)); err != nil {
		t.Fatal(err)
	}
	if err = heartbeat(t, s, ctx, b, 1, trustCaps(t, "active", c1, "recovery_only", c2)); err != nil {
		t.Fatal(err)
	}
	if err = heartbeat(t, s, ctx, c, 1, json.RawMessage(`{"node_ca_trust":{"version":2,"anything":true}}`)); err != nil {
		t.Fatalf("unknown report version refused the heartbeat: %v", err)
	}
	// A malformed report of the known version refuses the heartbeat.
	for i, bad := range []string{
		`{"node_ca_trust":{"version":1}}`,
		`{"node_ca_trust":{"version":1,"set_sha256":"00","members":[],"installed_issuer_spki_sha256":""}}`,
		`{"node_ca_trust":{"version":"1"}}`,
		`{"node_ca_trust":[]}`,
	} {
		if err = heartbeat(t, s, ctx, c, int64(10+i), json.RawMessage(bad)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("malformed report %s: %v", bad, err)
		}
	}
	st, err = s.NodeCARotationStatus(ctx, "admin")
	lag := laggardsOf(st)
	if err != nil || st.Readiness.Ready != 1 || len(lag) != 2 || lag[b.NodeID] != "not_trusted" || lag[c.NodeID] != "unknown_report" || st.Readiness.LaggardsTruncated {
		t.Fatalf("readiness %+v %v", st.Readiness, err)
	}

	// Refusals, none of which moves the state or writes an event.
	cases := []struct {
		name     string
		s        *Store
		actor    string
		from, to string
		exclude  []string
		want     error
	}{
		{"viewer", s, "viewer", from, to, nil, ErrUnauthorized},
		{"swapped names", s, "admin", to, from, nil, ErrNodeCAPhase},
		{"another successor", s, "admin", from, hexID(c3.id.CertSHA256), nil, ErrNodeCAPhase},
		{"uppercase", s, "admin", from, "AB" + to[2:], nil, ErrInvalid},
		{"bad node id", s, "admin", from, to, []string{"node"}, ErrInvalid},
		{"duplicate exclusion", s, "admin", from, to, []string{b.NodeID, b.NodeID}, ErrInvalid},
		{"laggards", s, "admin", from, to, nil, ErrNodeCANodesNotReady},
		{"one laggard left", s, "admin", from, to, []string{b.NodeID}, ErrNodeCANodesNotReady},
		{"unknown node", s, "admin", from, to, []string{b.NodeID, c.NodeID, "0123456789abcdef0123456789abcdef"}, ErrNodeCAExclusionUnknown},
		{"revoked node", s, "admin", from, to, []string{b.NodeID, c.NodeID, d.NodeID}, ErrNodeCAExclusionUnknown},
		{"swapped configuration", restart(t, db, c2, c1.pem), "admin", from, to, []string{b.NodeID, c.NodeID}, ErrNodeCAActiveNotSource},
		{"successor not loaded", restart(t, db, c1), "admin", from, to, []string{b.NodeID, c.NodeID}, ErrNodeCAActiveNotSource},
		{"another active CA", restart(t, db, c3, c2.pem), "admin", from, to, []string{b.NodeID, c.NodeID}, ErrNodeCAActiveNotSource},
	}
	for _, tc := range cases {
		_, err := tc.s.CutOverNodeCA(ctx, tc.actor, tc.from, tc.to, tc.exclude)
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if phase, err := NodeCARotationPhase(ctx, db); err != nil || phase != NodeCAPhaseStaged {
		t.Fatalf("refusals moved the phase: %q %v", phase, err)
	}

	// Named exclusions (in any order) let it through; they are recorded
	// sorted.
	exclude := []string{c.NodeID, b.NodeID}
	st, err = s.CutOverNodeCA(ctx, "admin", from, to, exclude)
	if err != nil {
		t.Fatal(err)
	}
	sorted := slices.Sorted(slices.Values(exclude))
	if st.Phase != NodeCAPhaseCutOver || st.Generation != 2 || st.CutOverBy != "admin" || st.CutOverAt == nil || !slices.Equal(st.Excluded, sorted) || st.Readiness == nil || st.Readiness.Ready != 1 {
		t.Fatalf("cut-over status %+v", st)
	}
	// Replay: same CAs and exclusions return the state; other exclusions
	// conflict.
	if again, err := s.CutOverNodeCA(ctx, "admin", from, to, sorted); err != nil || again.Generation != 2 {
		t.Fatalf("replay %+v %v", again, err)
	}
	_, err = s.CutOverNodeCA(ctx, "admin", from, to, []string{b.NodeID})
	wantRefusal(t, err, ErrNodeCAPhase)
	if _, err = s.StageNodeCA(ctx, "admin", to); !errors.Is(err, ErrNodeCAPhase) {
		t.Fatalf("stage after cut-over: %v", err)
	}

	// Audit: one cut-over event and one event per excluded node, public
	// identities and node IDs only; the chain verifies.
	rows, err := db.QueryContext(ctx, `SELECT action,target_kind,target_id,details::text FROM audit_events WHERE action LIKE 'authority.node_ca.cutover%' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	type ev struct {
		action, kind, target string
		details              map[string]any
	}
	var events []ev
	for rows.Next() {
		var e ev
		var raw string
		if err = rows.Scan(&e.action, &e.kind, &e.target, &raw); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal([]byte(raw), &e.details); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	rows.Close()
	if len(events) != 3 {
		t.Fatalf("cut-over events %+v", events)
	}
	cut := events[0]
	if cut.action != "authority.node_ca.cutover" || cut.kind != "node_ca" || cut.target != to || cut.details["generation"] != float64(2) ||
		cut.details["from_ca_sha256"] != from || cut.details["to_ca_sha256"] != to || cut.details["from_spki_sha256"] != hexID(c1.id.SPKISHA256) || cut.details["to_spki_sha256"] != hexID(c2.id.SPKISHA256) ||
		cut.details["nodes"] != float64(3) || cut.details["ready_nodes"] != float64(1) || cut.details["excluded_nodes"] != float64(2) || len(cut.details) != 8 {
		t.Fatalf("cut-over event %+v", cut)
	}
	reports := map[string]string{b.NodeID: "not_trusted", c.NodeID: "unknown_report"}
	for _, e := range events[1:] {
		if e.action != "authority.node_ca.cutover_exclusion" || e.kind != "node" || reports[e.target] == "" || e.details["report"] != reports[e.target] || e.details["to_ca_sha256"] != to || e.details["generation"] != float64(2) || len(e.details) != 3 {
			t.Fatalf("exclusion event %+v", e)
		}
		delete(reports, e.target)
	}
	if receipt, err := audit.VerifyDatabase(ctx, db, 1, true); err != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatalf("audit chain %+v %v", receipt, err)
	}

	// Startup rule in cut_over: the source (restart not done yet) or the
	// successor, nothing else; compared by key.
	for _, ca := range []rotationCA{c1, c2} {
		if err = CheckNodeCARotationConfiguration(ctx, db, ca.id); err != nil {
			t.Fatalf("cut_over refused %v", err)
		}
	}
	if err = CheckNodeCARotationConfiguration(ctx, db, c3.id); !errors.Is(err, ErrNodeCANotInRotation) {
		t.Fatalf("third CA after cut-over: %v", err)
	}

	// The restarted control plane (C2 active, C1 verify-only) issues under
	// C2; A's next leaf chains to C2.
	s2 := restart(t, db, c2, c1.pem)
	rotated, err := s2.Rotate(ctx, leaf(t, a), "cut-rotate", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rotated.CAPEM, c2.pem) || !bytes.Equal(issuerOf(t, db, ctx, rotated), c2.id.CertSHA256[:]) {
		t.Fatal("rotation after cut-over is not under the successor")
	}
	if err = s2.AcknowledgeRotation(ctx, leaf(t, rotated), "cut-rotate"); err != nil {
		t.Fatal(err)
	}

	// Retire of the source after cut-over: refused while loaded, then while
	// a usable C1 certificate remains (A's overlap row, B's and C's leaves,
	// the excluded nodes too); once drained it finishes the rotation and
	// clears the exclusions.
	_, err = s2.RetireNodeCA(ctx, "admin", c1.pem)
	wantRefusal(t, err, ErrNodeCAStillLoaded)
	s3 := restart(t, db, c2)
	_, err = s3.RetireNodeCA(ctx, "admin", c1.pem)
	wantRefusal(t, err, ErrNodeCANotDrained)
	for _, id := range []Identity{a, b, c} {
		drain(t, db, ctx, id.NodeID, c1.id.CertSHA256)
	}
	st, err = s3.RetireNodeCA(ctx, "admin", c1.pem)
	if err != nil || st.Phase != NodeCAPhaseSteady || st.Generation != 3 || st.Excluded != nil || st.Readiness != nil || len(st.Retired) != 1 || st.Retired[0].SPKISHA256 != hexID(c1.id.SPKISHA256) {
		t.Fatalf("retire after cut-over %+v %v", st, err)
	}
	var excluded sql.NullString
	if err = db.QueryRowContext(ctx, `SELECT cut_over_excluded::text FROM node_ca_rotation WHERE id=1`).Scan(&excluded); err != nil || excluded.Valid {
		t.Fatalf("exclusions not cleared %v %v", excluded, err)
	}
}

// Startup rule in staged: only the source may be active. A configuration
// with the successor active is the swapped one, refused until the cut-over
// is recorded; any other CA is refused. Steady accepts any CA.
func TestNodeCARotationStartupRule(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2, c3 := newRotationCA(t), newRotationCA(t), newRotationCA(t)
	for _, ca := range []rotationCA{c1, c2, c3} {
		if err := CheckNodeCARotationConfiguration(ctx, db, ca.id); err != nil {
			t.Fatalf("steady refused %v", err)
		}
	}
	s := restart(t, db, c1, c2.pem)
	if _, err := s.StageNodeCA(ctx, "admin", hexID(c2.id.CertSHA256)); err != nil {
		t.Fatal(err)
	}
	if err := CheckNodeCARotationConfiguration(ctx, db, c1.id); err != nil {
		t.Fatalf("staged source refused %v", err)
	}
	if err := CheckNodeCARotationConfiguration(ctx, db, caIdentity(t, resignCA(t, c2))); !errors.Is(err, ErrNodeCACutoverNotRecorded) {
		t.Fatalf("swapped (re-signed successor): %v", err)
	}
	if err := CheckNodeCARotationConfiguration(ctx, db, c3.id); !errors.Is(err, ErrNodeCANotInRotation) {
		t.Fatalf("third CA while staged: %v", err)
	}
}

// With no non-revoked node at all, cut-over needs no exclusion.
func TestNodeCACutoverEmptyFleet(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2 := newRotationCA(t), newRotationCA(t)
	s := restart(t, db, c1, c2.pem)
	if _, err := s.StageNodeCA(ctx, "admin", hexID(c2.id.CertSHA256)); err != nil {
		t.Fatal(err)
	}
	st, err := s.CutOverNodeCA(ctx, "admin", hexID(c1.id.CertSHA256), hexID(c2.id.CertSHA256), nil)
	if err != nil || st.Phase != NodeCAPhaseCutOver || st.Excluded == nil || len(st.Excluded) != 0 || st.Readiness.Nodes != 0 {
		t.Fatalf("empty fleet cut-over %+v %v", st, err)
	}
}

// PostgreSQL jsonb may reorder object fields. A case-insensitive decoder
// can see a recovery-only CA at heartbeat time and an active CA at cut-over.
func TestNodeCACutoverRefusesAmbiguousStoredRole(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2 := newRotationCA(t), newRotationCA(t)
	s := restart(t, db, c1, c2.pem)
	a := enrollNode(t, s, ctx, "cut-role")
	if _, err := s.StageNodeCA(ctx, "admin", hexID(c2.id.CertSHA256)); err != nil {
		t.Fatal(err)
	}
	stale := trustCaps(t, "active", c1, "recovery_only", c2)
	ambiguous := bytes.Replace(stale, []byte(`"role":"recovery_only"`), []byte(`"role":"active","ROLE":"recovery_only"`), 1)
	if err := heartbeat(t, s, ctx, a, 1, ambiguous); !errors.Is(err, ErrInvalid) {
		t.Errorf("ambiguous heartbeat: %v", err)
	}

	// Simulate data persisted by an earlier release.
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET capabilities=$2 WHERE id=$1`, a.NodeID, string(ambiguous)); err != nil {
		t.Fatal(err)
	}
	st, err := s.NodeCARotationStatus(ctx, "admin")
	if err != nil || st.Readiness == nil || st.Readiness.Ready != 0 || laggardsOf(st)[a.NodeID] != "unknown_report" {
		t.Errorf("ambiguous stored role: %+v %v", st.Readiness, err)
	}
	from, to := hexID(c1.id.CertSHA256), hexID(c2.id.CertSHA256)
	if _, err := s.CutOverNodeCA(ctx, "admin", from, to, nil); !errors.Is(err, ErrNodeCANodesNotReady) {
		t.Fatalf("ambiguous report allowed cut-over: %v", err)
	}
	if err := heartbeat(t, s, ctx, a, 2, stale); err != nil {
		t.Fatal(err)
	}
	st, err = s.NodeCARotationStatus(ctx, "admin")
	if err != nil || laggardsOf(st)[a.NodeID] != "not_trusted" {
		t.Fatalf("recovery-only successor: %+v %v", st.Readiness, err)
	}
	if err := heartbeat(t, s, ctx, a, 3, trustCaps(t, "active", c1, "active", c2)); err != nil {
		t.Fatal(err)
	}
	st, err = s.NodeCARotationStatus(ctx, "admin")
	if err != nil || st.Readiness == nil || st.Readiness.Ready != 1 {
		t.Fatalf("fresh successor: %+v %v", st.Readiness, err)
	}
	st, err = s.CutOverNodeCA(ctx, "admin", from, to, nil)
	if err != nil || st.Phase != NodeCAPhaseCutOver {
		t.Fatalf("fresh successor cut-over: %s %v", st.Phase, err)
	}
}
