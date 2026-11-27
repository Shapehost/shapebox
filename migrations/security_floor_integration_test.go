//go:build integration

package migrations

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// releaseSecurityFloorVersion is this migration's number. If another migration
// takes it first, renumber the file and this constant together.
const releaseSecurityFloorVersion = 83

// REL-05 A3 (migration 0083): one row at floor 0 that only rises.
func TestReleaseSecurityFloorMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()
	v := releaseSecurityFloorVersion
	if plan[v-1].name != "release_security_floor" || plan[v-1].checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(releaseSecurityFloorSQL))) || int64(len(plan)) != Version {
		t.Fatalf("migration %d is %q", v, plan[v-1].name)
	}
	if e := apply(ctx, db, plan[:v-1]); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e := Apply(ctx, db); e != nil {
			t.Fatal(e)
		}
	}
	s, e := ReadSecurityFloor(ctx, db)
	if e != nil || s.Floor != 0 || !strings.HasSuffix(s.RaisedAt, "Z") {
		t.Fatal("initial floor", s, e)
	}
	refused := map[string]string{
		// The BEFORE trigger refuses an insert, a change of id and a lower value
		// before any CHECK runs.
		`INSERT INTO release_security_floor VALUES(2,0,clock_timestamp())`: "release_security_floor_monotonic",
		`INSERT INTO release_security_floor VALUES(1,0,clock_timestamp())`: "release_security_floor_monotonic",
		`UPDATE release_security_floor SET security_floor=-1`:              "release_security_floor_monotonic",
		`UPDATE release_security_floor SET security_floor=65536`:           "release_security_floor_range",
		`DELETE FROM release_security_floor`:                               "release_security_floor_monotonic",
		`TRUNCATE release_security_floor`:                                  "release_security_floor_monotonic",
		`UPDATE release_security_floor SET id=2`:                           "release_security_floor_monotonic",
	}
	check := func(refused map[string]string) {
		t.Helper()
		for q, constraint := range refused {
			_, e := db.ExecContext(ctx, q)
			if e == nil || !strings.Contains(e.Error(), constraint) && !strings.Contains(fmt.Sprintf("%#v", e), constraint) {
				t.Errorf("%s: %v, want %s", q, e, constraint)
			}
		}
	}
	check(refused)
	if _, e = db.ExecContext(ctx, `UPDATE release_security_floor SET security_floor=3`); e != nil {
		t.Fatal("raise", e)
	}
	// A downgrade through SQL: the trigger refuses any lower value.
	check(map[string]string{
		`UPDATE release_security_floor SET security_floor=2`: "release_security_floor_monotonic",
		`UPDATE release_security_floor SET security_floor=0`: "release_security_floor_monotonic",
	})
	// The same value is not a lowering (a no-op update of raised_at).
	if _, e = db.ExecContext(ctx, `UPDATE release_security_floor SET raised_at=clock_timestamp()`); e != nil {
		t.Fatal("same-value update", e)
	}
	if s, _ = ReadSecurityFloor(ctx, db); s.Floor != 3 {
		t.Fatal("floor", s)
	}
}

// TestSecurityFloorRaisedAtStartReportOnly is the start check of design §3.2: a
// newer binary raises the floor, an older one (a downgrade) is reported as a start
// an enforcing control plane would refuse, and never lowers it.
func TestSecurityFloorRaisedAtStartReportOnly(t *testing.T) {
	db, ctx := testDatabase(t)
	o, e := ApplyAndObserveSecurityFloor(ctx, db, 0)
	if e != nil || o.Floor != 0 || o.Raised || o.WouldRefuse() || o.Message() != "" {
		t.Fatal("epoch 0 start", o, e)
	}
	if o, e = ApplyAndObserveSecurityFloor(ctx, db, 2); e != nil || o.Floor != 2 || !o.Raised || o.WouldRefuse() {
		t.Fatal("epoch 2 start", o, e)
	}
	for _, older := range []int{1, 0} {
		o, e = ApplyAndObserveSecurityFloor(ctx, db, older)
		if e != nil || o.Floor != 2 || o.Raised || !o.WouldRefuse() || !strings.HasPrefix(o.Message(), BelowSecurityFloorCode+": control-plane security epoch") {
			t.Fatal("downgrade start", older, o, e)
		}
	}
	if s, _ := ReadSecurityFloor(ctx, db); s.Floor != 2 {
		t.Fatal("a downgrade start lowered the floor", s)
	}
	for _, bad := range []int{-1, MaxSecurityEpoch + 1} {
		if _, e = ApplyAndObserveSecurityFloor(ctx, db, bad); e == nil {
			t.Fatal("out-of-range epoch", bad)
		}
	}
	if o, e = ApplyAndObserveSecurityFloor(ctx, db, MaxSecurityEpoch); e != nil || o.Floor != MaxSecurityEpoch {
		t.Fatal("max epoch", o, e)
	}
}

// TestSecurityFloorConcurrentStarts serializes on the migration advisory lock: the
// floor ends at the highest epoch that started, and exactly one start per distinct
// higher epoch reports a raise.
func TestSecurityFloorConcurrentStarts(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	epochs := []int{3, 1, 7, 7, 2, 5, 0, 7, 6, 4, 7, 1}
	results := make([]SecurityFloorObservation, len(epochs))
	errs := make([]error, len(epochs))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, epoch := range epochs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results[i], errs[i] = ApplyAndObserveSecurityFloor(ctx, db, epoch)
		}()
	}
	close(start)
	wg.Wait()
	raisedTo7 := 0
	for i, o := range results {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if o.Floor < o.Epoch || (o.Raised && o.Floor != o.Epoch) {
			t.Fatalf("start %d: %+v", i, o)
		}
		if o.Raised && o.Epoch == 7 {
			raisedTo7++
		}
	}
	if raisedTo7 != 1 {
		t.Fatal("raises to 7:", raisedTo7)
	}
	if s, _ := ReadSecurityFloor(ctx, db); s.Floor != 7 {
		t.Fatal("final floor", s)
	}
}

// TestSecurityFloorFailedStartRaisesNothing pins the transaction: a start whose
// migration fails leaves the floor unchanged.
func TestSecurityFloorFailedStartRaisesNothing(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,sha256) VALUES($1,'future',repeat('0',64))`, Version+1); e != nil {
		t.Fatal(e)
	}
	if _, e := ApplyAndObserveSecurityFloor(ctx, db, 9); e == nil {
		t.Fatal("a database with an unknown migration started")
	}
	if s, _ := ReadSecurityFloor(ctx, db); s.Floor != 0 {
		t.Fatal("a failed start raised the floor", s)
	}
}
