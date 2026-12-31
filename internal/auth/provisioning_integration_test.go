//go:build integration

package auth

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProvisioningNormalUsersProjectsAndReplay(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	key := func() string {
		id, e := identifier()
		if e != nil {
			t.Fatal(e)
		}
		return id
	}
	createKey := key()
	spec := ProvisionSpec{Email: "ordinary@example.test"}
	password := "new ordinary account password"
	user, e := s.Provision(ctx, admin.SessionToken, createKey, "user.create", spec, password)
	if e != nil {
		t.Fatal(e)
	}
	for _, pw := range []string{password, "a changed account password"} {
		if _, e = s.Provision(ctx, admin.SessionToken, createKey, "user.create", spec, pw); !errors.Is(e, ErrProvisionConflict) {
			t.Fatal("one-shot user creation replay", e)
		}
	}
	if _, e = s.Provision(ctx, admin.SessionToken, key(), "user.create", spec, password); !errors.Is(e, ErrProvisionConflict) {
		t.Fatal("existing email adopted", e)
	}
	ordinary, e := s.Login(ctx, spec.Email, password)
	if e != nil || ordinary.User.PlatformAdmin || ordinary.User.ID != user.UserID {
		t.Fatal("ordinary login", e)
	}
	if _, e = s.Provision(ctx, ordinary.SessionToken, key(), "project.create", ProvisionSpec{Name: "Forbidden", OwnerID: user.UserID}, ""); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("ordinary account provisioned", e)
	}
	if _, e = s.AdminInventory(ctx, ordinary.SessionToken, "users", ""); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("ordinary account enumerated users", e)
	}
	projectKey := key()
	projectSpec := ProvisionSpec{Name: "User project", OwnerID: user.UserID}
	project, e := s.Provision(ctx, admin.SessionToken, projectKey, "project.create", projectSpec, "")
	if e != nil {
		t.Fatal(e)
	}
	replay, e := s.Provision(ctx, admin.SessionToken, projectKey, "project.create", projectSpec, "")
	if e != nil || replay.ID != project.ID {
		t.Fatal("project replay", e)
	}
	projectSpec.Name = "Changed"
	if _, e = s.Provision(ctx, admin.SessionToken, projectKey, "project.create", projectSpec, ""); !errors.Is(e, ErrProvisionConflict) {
		t.Fatal("changed project replay", e)
	}
	projects, e := s.Projects(ctx, ordinary.SessionToken)
	if e != nil || len(projects) != 1 || projects[0].ID != project.ProjectID || projects[0].Role != "owner" {
		t.Fatal("ordinary project isolation", e, projects)
	}
	member := ProvisionSpec{ProjectID: project.ProjectID, UserID: user.UserID, Role: "viewer"}
	if _, e = s.Provision(ctx, admin.SessionToken, key(), "member.set", member, ""); !errors.Is(e, ErrProvisionConflict) {
		t.Fatal("last owner demoted", e)
	}
	member.UserID = admin.User.ID
	member.Role = "owner"
	if _, e = s.Provision(ctx, admin.SessionToken, key(), "member.set", member, ""); e != nil {
		t.Fatal(e)
	}
	member.UserID = user.UserID
	member.Role = "operator"
	setKey := key()
	set, e := s.Provision(ctx, admin.SessionToken, setKey, "member.set", member, "")
	if e != nil {
		t.Fatal(e)
	}
	remove := member
	remove.Role = ""
	if _, e = s.Provision(ctx, admin.SessionToken, key(), "member.remove", remove, ""); e != nil {
		t.Fatal(e)
	}
	// A receipt lookup must preserve both later changes and the audit count.
	if got, err := s.MembershipReceipt(ctx, admin.SessionToken, setKey, "member.set", member); err != nil || got.ID != set.ID || !got.CreatedAt.Equal(set.CreatedAt) {
		t.Fatal("historical assignment lookup", err)
	}
	if _, err := s.MembershipReceipt(ctx, admin.SessionToken, key(), "member.set", member); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing assignment was submitted", err)
	}
	if _, err := s.MembershipReceipt(ctx, admin.SessionToken, createKey, "user.create", spec); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("non-membership lookup", err)
	}
	replay, e = s.Provision(ctx, admin.SessionToken, setKey, "member.set", member, "")
	if e != nil || replay.ID != set.ID {
		t.Fatal("membership replay", e)
	}
	projects, e = s.Projects(ctx, ordinary.SessionToken)
	if e != nil || len(projects) != 0 {
		t.Fatal("replay restored revoked membership", e, projects)
	}
	inventory, e := s.AdminInventory(ctx, admin.SessionToken, "users", "")
	if e != nil || len(inventory.Entries) != 2 || inventory.Truncated {
		t.Fatal("inventory", e)
	}
	// SEC-07: every committed change records one event naming its
	// receipt, actor and previous role; refusals and replays record none,
	// and no email or project name reaches the chain.
	rows, e := db.QueryContext(ctx, `SELECT action,actor_id,platform_admin,project_id,target_kind,target_id,operation_id,details::text FROM audit_events WHERE action IN ('user.create','project.create','member.set','member.remove','user.disable') ORDER BY seq`)
	if e != nil {
		t.Fatal(e)
	}
	var got []string
	for rows.Next() {
		var action, actor, projectID, kind, target, operation, details string
		var platformAdmin bool
		if e = rows.Scan(&action, &actor, &platformAdmin, &projectID, &kind, &target, &operation, &details); e != nil {
			t.Fatal(e)
		}
		var receipt string
		if e = db.QueryRowContext(ctx, `SELECT action FROM operations WHERE id=$1 AND project_id=$2`, operation, "admin:"+admin.User.ID).Scan(&receipt); e != nil || receipt != "admin."+action || actor != admin.User.ID || !platformAdmin {
			t.Fatal("provisioning event receipt", action, receipt, actor, platformAdmin, e)
		}
		got = append(got, action+" "+projectID+" "+kind+" "+target+" "+details)
	}
	if e = rows.Close(); e != nil {
		t.Fatal(e)
	}
	p := project.ProjectID
	want := []string{
		"user.create  user " + user.UserID + " {}",
		"project.create " + p + " project " + p + ` {"owner_id": "` + user.UserID + `"}`,
		"member.set " + p + " membership " + p + "/" + admin.User.ID + ` {"role": "owner"}`,
		"member.set " + p + " membership " + p + "/" + user.UserID + ` {"role": "operator", "previous_role": "owner"}`,
		"member.remove " + p + " membership " + p + "/" + user.UserID + ` {"previous_role": "operator"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("provisioning events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	var leaked bool
	if e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events a WHERE strpos(to_jsonb(a)::text,$1)>0 OR strpos(to_jsonb(a)::text,$2)>0 OR strpos(to_jsonb(a)::text,$3)>0)`, spec.Email, "User project", password).Scan(&leaked); e != nil || leaked {
		t.Fatal("email, project name or password in the audit chain", e)
	}
	authAudit(t, ctx, db)
	var raw string
	var outbox int
	if e = db.QueryRowContext(ctx, `SELECT string_agg(desired_state::text || observed_state::text,',') FROM operations WHERE action LIKE 'admin.%'`).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(raw, password) || strings.Contains(raw, "password") || strings.Contains(raw, "argon2") {
		t.Fatal("secret in audit")
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM outbox_events o JOIN operations p ON p.id=o.operation_id WHERE p.action LIKE 'admin.%'`).Scan(&outbox); e != nil || outbox != 0 {
		t.Fatal("admin dispatched", e)
	}
	// Test authority changes directly, not account provisioning fixtures. There is
	// deliberately no product API for creating/promoting platform administrators.
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=false WHERE id=$1`, admin.User.ID); e != nil {
		t.Fatal(e)
	}
	if _, err := s.MembershipReceipt(ctx, admin.SessionToken, setKey, "member.set", member); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("demoted administrator read a receipt", err)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, setKey, "member.set", member, ""); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("demoted admin replay", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=true WHERE id=$1`, admin.User.ID); e != nil {
		t.Fatal(e)
	}
	if e = s.Logout(ctx, admin.SessionToken); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, setKey, "member.set", member, ""); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("logged out admin replay", e)
	}
}
func TestProvisioningConcurrentOwnersCannotBothDemote(t *testing.T) {
	s, _, ctx, _, admin := setup(t)
	key := func() string {
		id, e := identifier()
		if e != nil {
			t.Fatal(e)
		}
		return id
	}
	user, e := s.Provision(ctx, admin.SessionToken, key(), "user.create", ProvisionSpec{Email: "second@example.test"}, "second ordinary password")
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.Provision(ctx, admin.SessionToken, key(), "project.create", ProvisionSpec{Name: "Concurrent", OwnerID: admin.User.ID}, "")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Provision(ctx, admin.SessionToken, key(), "member.set", ProvisionSpec{ProjectID: p.ProjectID, UserID: user.UserID, Role: "owner"}, ""); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, id := range []string{admin.User.ID, user.UserID} {
		requestKey := key()
		wg.Add(1)
		go func(id, k string) {
			defer wg.Done()
			_, e := s.Provision(ctx, admin.SessionToken, k, "member.set", ProvisionSpec{ProjectID: p.ProjectID, UserID: id, Role: "viewer"}, "")
			results <- e
		}(id, requestKey)
	}
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for e := range results {
		if e == nil {
			success++
		} else if errors.Is(e, ErrProvisionConflict) {
			conflict++
		} else {
			t.Fatal(e)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal("owner race", success, conflict)
	}
}

func TestProvisioningRevocationWhileWaitingCannotReplay(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	key, e := identifier()
	if e != nil {
		t.Fatal(e)
	}
	spec := ProvisionSpec{Name: "Locked replay", OwnerID: admin.User.ID}
	if _, e = s.Provision(ctx, admin.SessionToken, key, "project.create", spec, ""); e != nil {
		t.Fatal(e)
	}
	// Hold the same session lock used by Logout. The service can authenticate
	// before revocation, but may not credit replay after waiting for that lock.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	hash, e := tokenHash("session", admin.SessionToken)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE token_hash=$1`, hash); e != nil {
		t.Fatal(e)
	}
	var holderPID int
	if e = tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&holderPID); e != nil {
		t.Fatal(e)
	}
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(ready)
		_, e := s.Provision(ctx, admin.SessionToken, key, "project.create", spec, "")
		done <- e
	}()
	<-ready
	// Wait until the request's PostgreSQL backend is actually blocked on our lock,
	// rather than relying on a sleep that can miss the authorization race. Only
	// this fixture's backends, blocked by tx: another test process's request
	// waiting on its own session row must not count.
	for {
		var waiting bool
		e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name=current_setting('application_name') AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE 'SELECT id FROM auth_sessions WHERE token_hash=%')`, holderPID).Scan(&waiting)
		if e != nil {
			t.Fatal(e)
		}
		if waiting {
			break
		}
		select {
		case e := <-done:
			t.Fatal("request did not wait", e)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if e = <-done; !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked waiting replay", e)
	}
}

func TestProvisioningExpectedRoleConcurrentEdits(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	const email, password = "second@example.test", "second admin password"
	user, err := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.create", ProvisionSpec{Email: email}, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=true WHERE id=$1`, user.UserID); err != nil {
		t.Fatal(err)
	}
	second, err := s.Login(ctx, email, password)
	if err != nil {
		t.Fatal(err)
	}
	projects, err := s.Projects(ctx, admin.SessionToken)
	if err != nil || len(projects) != 1 {
		t.Fatal("initial project", err)
	}
	add := ProvisionSpec{ProjectID: projects[0].ID, UserID: user.UserID, Role: "viewer", ExpectedRole: "absent"}
	key := provisionKey(t)
	receipt, err := s.Provision(ctx, admin.SessionToken, key, "member.set", add, "")
	if err != nil {
		t.Fatal(err)
	}
	conflict := func(key, action string, spec ProvisionSpec) {
		t.Helper()
		if _, err := s.Provision(ctx, admin.SessionToken, key, action, spec, ""); !errors.Is(err, ErrProvisionConflict) {
			t.Fatalf("expected conflict for %s %+v, got %v", action, spec, err)
		}
	}
	conflict(provisionKey(t), "member.set", add)
	changed := add
	changed.ExpectedRole = "viewer"
	conflict(key, "member.set", changed) // Same key and desired role, different precondition.

	// Even a second platform administrator cannot query the original actor's
	// receipt. All valid but unmatched bindings have the same outcome.
	wrongProject, wrongMember := add, add
	wrongProject.ProjectID, wrongMember.UserID = provisionKey(t), admin.User.ID
	for _, tc := range []struct {
		token string
		spec  ProvisionSpec
	}{
		{second.SessionToken, add},
		{admin.SessionToken, wrongProject},
		{admin.SessionToken, wrongMember},
		{admin.SessionToken, changed},
	} {
		got, err := s.MembershipReceipt(ctx, tc.token, key, "member.set", tc.spec)
		if !errors.Is(err, ErrNotFound) || got != (ProvisionReceipt{}) {
			t.Fatal("receipt escaped its exact binding", err)
		}
	}

	// Both administrators reviewed viewer access. Only one edit may commit.
	edit := changed
	edit.Role = "operator"
	remove := changed
	remove.Role = ""
	start := make(chan struct{})
	done := make(chan error, 2)
	for _, op := range []struct {
		token, key, action string
		spec               ProvisionSpec
	}{
		{admin.SessionToken, provisionKey(t), "member.remove", remove},
		{second.SessionToken, provisionKey(t), "member.set", edit},
	} {
		go func() {
			<-start
			_, err := s.Provision(ctx, op.token, op.key, op.action, op.spec, "")
			done <- err
		}()
	}
	close(start)
	a, b := <-done, <-done
	if a == nil {
		a, b = b, a
	}
	if !errors.Is(a, ErrProvisionConflict) || b != nil {
		t.Fatalf("expected one commit and one conflict, got %v and %v", a, b)
	}
	conflict(provisionKey(t), "member.set", edit)
	conflict(provisionKey(t), "member.remove", remove)
	replay, err := s.Provision(ctx, admin.SessionToken, key, "member.set", add, "")
	if err != nil || replay.ID != receipt.ID {
		t.Fatal("historical replay", err)
	}
	projects, err = s.Projects(ctx, second.SessionToken)
	if err != nil || len(projects) > 1 || len(projects) == 1 && projects[0].Role != "operator" {
		t.Fatal("stale edit or replay restored access", projects, err)
	}
}

func TestProvisioningExpiryDuringProjectWaitRollsBack(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	user, err := s.Provision(ctx, admin.SessionToken, provisionKey(t), "user.create", ProvisionSpec{Email: "target@example.test"}, "ordinary account password")
	if err != nil {
		t.Fatal(err)
	}
	projects, err := s.Projects(ctx, admin.SessionToken)
	if err != nil || len(projects) != 1 {
		t.Fatal("initial project", err)
	}
	spec := ProvisionSpec{ProjectID: projects[0].ID, UserID: user.UserID, Role: "viewer", ExpectedRole: "absent"}
	key := provisionKey(t)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var pid int
	if err = tx.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM projects WHERE id=$1 FOR UPDATE`, spec.ProjectID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	hash, err := tokenHash("session", admin.SessionToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '2 seconds' WHERE token_hash=$1`, hash); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.Provision(ctx, admin.SessionToken, key, "member.set", spec, "")
		done <- err
	}()
	// The project row is locked after the administrator and session. Confirm
	// the backend reached this wait and hold it through database-clock expiry.
	for {
		var waiting, expired bool
		err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
            WHERE datname=current_database() AND application_name=current_setting('application_name')
            AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid))
            AND query LIKE 'SELECT id FROM projects WHERE id=%'),
            expires_at<=clock_timestamp() FROM auth_sessions WHERE token_hash=$2`, pid, hash).Scan(&waiting, &expired)
		if err != nil {
			t.Fatal(err)
		}
		if waiting && expired {
			break
		}
		select {
		case err := <-done:
			t.Fatal("request did not wait for project", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = <-done; !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expired session", err)
	}
	var changed bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM project_memberships WHERE project_id=$1 AND user_id=$2)
        OR EXISTS(SELECT 1 FROM operations WHERE idempotency_key=$3)
        OR EXISTS(SELECT 1 FROM audit_events WHERE action='member.set' AND target_id=$1||'/'||$2)`, spec.ProjectID, spec.UserID, key).Scan(&changed)
	if err != nil || changed {
		t.Fatal("expired request left a membership, receipt or audit event", changed, err)
	}
}
