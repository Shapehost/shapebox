package sharedlimit

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/ratelimit"
)

// Every process maps a key to the same cell, and the cell depends on the
// installation secret.
func TestSlotIsKeyedBySecret(t *testing.T) {
	c := Class{ID: 1, Slots: 1 << 16}
	a, b := make([]byte, 32), make([]byte, 32)
	b[0] = 1
	same, differ := 0, 0
	for i := 0; i < 256; i++ {
		k := fmt.Sprint("198.51.100.", i)
		if Slot(a, c, k) == Slot(a, c, k) {
			same++
		}
		if Slot(a, c, k) != Slot(b, c, k) {
			differ++
		}
		if s := Slot(a, c, k); s < 0 || s >= 1<<16 {
			t.Fatal("slot out of range", s)
		}
		if s := Slot(a, Class{ID: 1}, k); s < 0 {
			t.Fatal("exact slot negative", s)
		}
	}
	if same != 256 || differ < 250 {
		t.Fatal("slot keying", same, differ)
	}
}

// Each charge is one primary-key upsert guarded by the previous charge; the
// statement never reads the table except by primary key.
func TestStatementShape(t *testing.T) {
	s := statement(3)
	if strings.Count(s, "INSERT INTO request_limit_cells") != 3 || strings.Count(s, "ON CONFLICT (class, slot) DO UPDATE") != 3 || !strings.Contains(s, "WHERE EXISTS (SELECT 1 FROM c1)") || strings.Contains(s, "WHERE EXISTS (SELECT 1 FROM c2)") {
		t.Fatal(s)
	}
	if strings.Count(s, "FROM request_limit_cells r WHERE r.class = $") != 3 {
		t.Fatal("non-key read", s)
	}
}

// Invalid input is refused without touching the database.
func TestAdmitRejectsInvalidChargesWithoutDatabase(t *testing.T) {
	l := New(&sql.DB{})
	good := Class{ID: 1, Rate: ratelimit.Rate{Burst: 1, PerSecond: 1}}
	for _, charges := range [][]Charge{nil, {{good, "a"}, {good, "b"}, {good, "c"}, {good, "d"}, {good, "e"}}, {{Class{ID: 0, Rate: good.Rate}, "a"}}, {{Class{ID: 1}, "a"}}} {
		if _, err := l.Admit(context.Background(), charges...); err == nil {
			t.Fatal("accepted", fmt.Sprint(charges))
		}
	}
	if l.Calls() != 0 {
		t.Fatal("invalid charges reached the database")
	}
}
