//go:build integration

package machines

import (
	"crypto/sha256"
	"testing"
)

// M7-03 §5 item 14: relay endpoints refuse permanently refused node
// certificates before taking a slot. The snapshot must list exactly the
// unexpired certificates that LockIdentity can never accept again, and must
// never list a certificate that currently authenticates.
func TestRefusedNodeCertificatesListsOnlyTerminalRefusals(t *testing.T) {
	s, db, ctx, cert, _, _ := execStoreFixture(t)
	fingerprint := sha256.Sum256(cert.Raw)
	listed := func() bool {
		t.Helper()
		list, complete, e := s.RefusedNodeCertificates(ctx)
		if e != nil || !complete {
			t.Fatal(e, complete)
		}
		for _, f := range list {
			if f == fingerprint {
				return true
			}
		}
		return false
	}
	set := func(sql string) {
		t.Helper()
		if _, e := db.ExecContext(ctx, sql, fingerprint[:]); e != nil {
			t.Fatal(e)
		}
	}
	for _, c := range []struct {
		name, sql     string
		refused, auth bool
	}{
		{"active", `UPDATE node_certificates SET status='active',overlap_until=NULL WHERE fingerprint=$1`, false, true},
		{"overlap-open", `UPDATE node_certificates SET status='overlap',overlap_until=clock_timestamp()+interval '5 minutes' WHERE fingerprint=$1`, false, true},
		{"overlap-ended", `UPDATE node_certificates SET status='overlap',overlap_until=clock_timestamp()-interval '1 second' WHERE fingerprint=$1`, true, false},
		{"retired", `UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE fingerprint=$1`, true, false},
		{"node-revoked", `WITH c AS (UPDATE node_certificates SET status='active',overlap_until=NULL WHERE fingerprint=$1 RETURNING node_id) UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id=(SELECT node_id FROM c)`, true, false},
		{"expired", `UPDATE node_certificates SET not_before=clock_timestamp()-interval '2 hours',not_after=clock_timestamp()-interval '1 hour' WHERE fingerprint=$1`, false, false},
	} {
		set(c.sql)
		if got := listed(); got != c.refused {
			t.Fatalf("%s: listed=%v want %v", c.name, got, c.refused)
		}
		_, e := s.ValidateTerminalNode(ctx, cert)
		if (e == nil) != c.auth {
			t.Fatalf("%s: identity check %v, want authenticated=%v", c.name, e, c.auth)
		}
		// A listed certificate must never pass the authoritative check.
		if c.refused && e == nil {
			t.Fatalf("%s: listed certificate still authenticates", c.name)
		}
	}
}
