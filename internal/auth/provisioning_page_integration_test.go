//go:build integration

package auth

import (
	"errors"
	"fmt"
	"testing"
)

func TestAdminInventoryPages(t *testing.T) {
	s, db, ctx, _, admin := setup(t)
	project := fmt.Sprintf("%032x", 1)
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash) SELECT lpad(to_hex(n),32,'0'),n::text||'@example.test','unused' FROM generate_series(1,512) n`,
		`INSERT INTO projects(id,name) SELECT lpad(to_hex(n),32,'0'),'project '||n FROM generate_series(1,512) n`,
		`INSERT INTO project_memberships(project_id,user_id,role) SELECT lpad('1',32,'0'),lpad(to_hex(n),32,'0'),'viewer' FROM generate_series(1,512) n`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		kind, scope, query string
		count              int
	}{
		{"users", "", "SELECT id FROM auth_users ORDER BY id", 513},
		{"projects", "", "SELECT id FROM projects ORDER BY id", 513},
		{"members", project, "SELECT user_id FROM project_memberships WHERE role='viewer' ORDER BY user_id", 512},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			rows, err := db.QueryContext(ctx, tc.query)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var ids []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			if len(ids) != tc.count {
				t.Fatalf("fixture size %d", len(ids))
			}
			page, err := s.AdminInventory(ctx, admin.SessionToken, tc.kind, tc.scope)
			if err != nil {
				t.Fatal(err)
			}
			for len(ids) > 0 {
				n := min(len(ids), 256)
				if len(page.Entries) != n || page.Truncated != (len(ids) > n) {
					t.Fatalf("remaining %d got %d truncated %t", len(ids), len(page.Entries), page.Truncated)
				}
				for i, entry := range page.Entries {
					if entry.ID != ids[i] {
						t.Fatalf("got %s want %s", entry.ID, ids[i])
					}
				}
				after := page.Entries[n-1].ID
				if tc.kind == "members" && page.Truncated {
					if _, err := db.ExecContext(ctx, "DELETE FROM project_memberships WHERE project_id=$1 AND user_id=$2", project, after); err != nil {
						t.Fatal(err)
					}
				}
				ids = ids[n:]
				page, err = s.AdminInventoryPage(ctx, admin.SessionToken, tc.kind, tc.scope, after)
				if err != nil {
					t.Fatal(err)
				}
			}
			if page.Entries == nil || len(page.Entries) != 0 || page.Truncated {
				t.Fatal("expected empty final page")
			}
		})
	}
	if _, err := db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=false WHERE platform_admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdminInventoryPage(ctx, admin.SessionToken, "users", "", project); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("demoted admin: %v", err)
	}
}
