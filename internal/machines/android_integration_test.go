//go:build integration

package machines

import (
	"errors"
	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"strings"
	"testing"
)

func TestAndroidAuthorityRejectsRevokedCrossProjectAndViewer(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	session := strings.Repeat("9", 32)
	if _, e := db.ExecContext(ctx, `INSERT INTO auth_sessions(id,user_id,token_hash,expires_at) VALUES($1,'operator',decode(repeat('99',32),'hex'),clock_timestamp()+interval '1 hour')`, session); e != nil {
		t.Fatal(e)
	}
	p := auth.Principal{User: auth.User{ID: "operator"}, SessionID: session}
	for _, test := range []struct{ name, project, actor, session string }{
		{"foreign project", "other", "operator", session}, {"viewer", execProject, "viewer", session}, {"foreign session", execProject, "operator", strings.Repeat("8", 32)},
	} {
		t.Run(test.name, func(t *testing.T) {
			q := auth.Principal{User: auth.User{ID: test.actor}, SessionID: test.session}
			if _, _, e := s.AdmitAndroid(ctx, q, test.project, c.MachineID, "android-test", AndroidInput{Action: "describe"}); !errors.Is(e, ErrUnauthorized) {
				t.Fatal(e)
			}
		})
	}
	if _, e := db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, session); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.AdmitAndroid(ctx, p, execProject, c.MachineID, "android-test", AndroidInput{Action: "describe"}); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = desktopPrincipal(ctx, tx, p, execProject, guestdesktop.ModeControl); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("late authorization accepted revoked session", e)
	}
}
