//go:build integration

package enrollment

import (
	"strings"
	"testing"
)

// SNP-06/SNP-13 S1: revoking a node withdraws its live publication credential
// holder rows in the revocation's transaction, names the count in node.revoke,
// and leaves withdrawn rows and other nodes' rows alone. A repeated revoke
// changes nothing.
func TestNodeRevokeWithdrawsPublicationCredentialHolders(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	node := identity.NodeID
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('other','pool','other-serial',decode(repeat('cd',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`); e != nil {
		t.Fatal(e)
	}
	insert := `INSERT INTO snapshot_publication_credential_holders(id,node_id,backend_id,backend_config_sha256,backend_scope,role,granted_by,granted_at,revoked_by,revoked_at) VALUES($1,$2,$3,$4,'local',$5,'admin',clock_timestamp(),$6,CASE WHEN $6::text IS NULL THEN NULL ELSE clock_timestamp() END)`
	for _, row := range []struct {
		id, node, backend, role string
		revokedBy               any
	}{
		{strings.Repeat("1", 32), node, "a", "collector", nil},
		{strings.Repeat("2", 32), node, "b", "publisher", nil},
		{strings.Repeat("3", 32), node, "c", "collector", "earlier"},
		{strings.Repeat("4", 32), "other", "a", "collector", nil},
	} {
		if _, e := db.ExecContext(ctx, insert, row.id, row.node, row.backend, strings.Repeat("a", 64), row.role, row.revokedBy); e != nil {
			t.Fatal(e)
		}
	}
	if e := s.RevokeWithReason(ctx, "viewer", node, ""); e == nil {
		t.Fatal("non-administrator revoked")
	}
	live := func(id string) (bool, string) {
		t.Helper()
		var revokedBy *string
		if e := db.QueryRowContext(ctx, `SELECT revoked_by FROM snapshot_publication_credential_holders WHERE id=$1`, id).Scan(&revokedBy); e != nil {
			t.Fatal(e)
		}
		if revokedBy == nil {
			return true, ""
		}
		return false, *revokedBy
	}
	if ok, _ := live(strings.Repeat("1", 32)); !ok {
		t.Fatal("refused revoke withdrew a holder")
	}
	if e := s.RevokeWithReason(ctx, "admin", node, "decommission"); e != nil {
		t.Fatal(e)
	}
	for id, want := range map[string]string{strings.Repeat("1", 32): "admin", strings.Repeat("2", 32): "admin", strings.Repeat("3", 32): "earlier"} {
		if ok, by := live(id); ok || by != want {
			t.Fatalf("holder %s live=%v revoked_by=%q, want %q", id, ok, by, want)
		}
	}
	if ok, _ := live(strings.Repeat("4", 32)); !ok {
		t.Fatal("another node's holder withdrawn")
	}
	// enrollmentAudit decodes details as strings; the count is a number.
	revokes := func() (int, int, string) {
		t.Helper()
		var n, withdrawn int
		var previous string
		if e := db.QueryRowContext(ctx, `SELECT count(*),COALESCE(max((details->>'holders_withdrawn')::int),0),COALESCE(max(details->>'previous_state'),'') FROM audit_events WHERE action='node.revoke' AND target_id=$1`, node).Scan(&n, &withdrawn, &previous); e != nil {
			t.Fatal(e)
		}
		return n, withdrawn, previous
	}
	if n, withdrawn, previous := revokes(); n != 1 || withdrawn != 2 || previous == "" {
		t.Fatalf("node.revoke events %d holders_withdrawn %d previous %q", n, withdrawn, previous)
	}
	if e := s.RevokeWithReason(ctx, "admin", node, ""); e != nil {
		t.Fatal(e)
	}
	if n, _, _ := revokes(); n != 1 {
		t.Fatal("repeated revoke recorded", n)
	}
	// A node without holder rows records no count.
	if e := s.RevokeWithReason(ctx, "admin", "other", ""); e != nil {
		t.Fatal(e)
	}
	if ok, by := live(strings.Repeat("4", 32)); ok || by != "admin" {
		t.Fatal("other node's holder kept", by)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('bare','pool','bare-serial',decode(repeat('ef',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour')`); e != nil {
		t.Fatal(e)
	}
	if e := s.RevokeWithReason(ctx, "admin", "bare", ""); e != nil {
		t.Fatal(e)
	}
	var present bool
	if e := db.QueryRowContext(ctx, `SELECT details ? 'holders_withdrawn' FROM audit_events WHERE action='node.revoke' AND target_id='bare'`).Scan(&present); e != nil || present {
		t.Fatal("zero holders_withdrawn recorded", present, e)
	}
}
