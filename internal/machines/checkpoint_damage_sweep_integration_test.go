//go:build integration

package machines

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCheckpointDamageStartupSweep(t *testing.T) {
	s, db, ctx, _, _, _ := execStoreFixture(t)
	if next, err := s.reconcileNextDamageStartup(ctx, "invalid"); next != "invalid" || !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid cursor", next, err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Only rows 2 and 6 have a stored result and the matching pending
	// recovery operation in the same project.
	for _, q := range []string{
		`CREATE TEMP TABLE checkpoint_damage_fences (project_id text,recovery_operation_id text,recovery_sha256 text,recovery_result jsonb) ON COMMIT DROP`,
		`CREATE TEMP TABLE operations (id text,project_id text,action text,status text) ON COMMIT DROP`,
		`INSERT INTO checkpoint_damage_fences SELECT repeat('a',32),lpad(to_hex(i),32,'0'),repeat(to_hex(i),64),
 CASE WHEN i<>1 THEN '{}'::jsonb END FROM generate_series(6,1,-1) i`,
		`INSERT INTO operations SELECT lpad(to_hex(i),32,'0'),CASE WHEN i=3 THEN repeat('b',32) ELSE repeat('a',32) END,
 CASE WHEN i=4 THEN 'machine.start' ELSE 'machine.checkpoint.damage-recover' END,
 CASE WHEN i=5 THEN 'succeeded' ELSE 'pending' END FROM generate_series(1,6) i`,
	} {
		if _, err = tx.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	cursor := ""
	for _, i := range []int{2, 6, 0, 2} {
		var want damageStartupTarget
		if i != 0 {
			want = damageStartupTarget{project: strings.Repeat("a", 32), op: fmt.Sprintf("%032x", i), digest: strings.Repeat(fmt.Sprint(i), 64)}
		}
		got, err := nextDamageStartup(ctx, tx, cursor)
		if err != nil || got != want {
			t.Fatal("selection after", cursor, got, err)
		}
		cursor = got.op
	}
}
