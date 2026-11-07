//go:build integration

package migrations

import "testing"

func TestRetirementUpgradePreservesQualificationHistory(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}, {7, "node_artifact_policy", Version7SHA256, artifactPolicySQL}}
	if e := apply(ctx, db, prior); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('retirement-upgrade','lab','1',decode(repeat('ab',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour'); INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256) VALUES(repeat('a',32),'retirement-upgrade',repeat('b',32),1,repeat('c',64))`); e != nil {
		t.Fatal(e)
	}
	var before string
	if e := db.QueryRowContext(ctx, `SELECT to_jsonb(q)::text FROM node_qualifications q`).Scan(&before); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	var after string
	var absent bool
	if e := db.QueryRowContext(ctx, `SELECT (to_jsonb(q)-'retired_at'-'retirement_key')::text,retired_at IS NULL AND retirement_key IS NULL FROM node_qualifications q`).Scan(&after, &absent); e != nil || after != before || !absent {
		t.Fatal("history changed", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_qualifications SET retired_at=clock_timestamp()`); e == nil {
		t.Fatal("unpaired retirement accepted")
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
}
