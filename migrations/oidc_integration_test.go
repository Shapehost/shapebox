//go:build integration

package migrations

import "testing"

func TestOIDCUpgradePreservesLocalAccountAndSession(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := apply(ctx, db, migrationPlan()[:32]); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('existing','existing@example.test','unchanged-hash',true); INSERT INTO auth_sessions(id,user_id,token_hash,expires_at) VALUES('existing-session','existing',decode(repeat('a',64),'hex'),clock_timestamp()+interval '1 hour')`); e != nil {
		t.Fatal(e)
	}
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if e := Verify(ctx, db); e != nil {
		t.Fatal(e)
	}
	var hash string
	var admin, live bool
	if e := db.QueryRowContext(ctx, `SELECT u.password_hash,u.platform_admin,s.revoked_at IS NULL FROM auth_users u JOIN auth_sessions s ON s.user_id=u.id WHERE u.id='existing'`).Scan(&hash, &admin, &live); e != nil || hash != "unchanged-hash" || !admin || !live {
		t.Fatal("upgrade changed local authority", e)
	}
	var count int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM auth_oidc_identities`).Scan(&count); e != nil || count != 0 {
		t.Fatal("upgrade auto-linked account", e)
	}
}
