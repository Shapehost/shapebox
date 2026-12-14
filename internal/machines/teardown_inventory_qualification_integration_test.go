//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

func TestTeardownOwnerQualificationHistory(t *testing.T) {
	_, db, ctx, _ := admissionFixture(t)
	check := func(r hostruntime.Receipt, valid bool) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		g, selected, err := teardownQualification(ctx, tx, "node-a", r.GenerationSHA256, r.OperationID)
		if valid {
			_, want := sealRestartReceipt(t, &r)
			if err != nil || selected != want || !reflect.DeepEqual(g, *r.HostGeneration) {
				t.Fatalf("historical generation mismatch: %v", err)
			}
		} else if selected != "" || !errors.Is(err, ErrConflict) || g != (hostruntime.HostGeneration{}) {
			t.Fatalf("expected no generation and conflict, got %v, %v", g, err)
		}
	}
	r := restartReceiptFixture(t)
	check(r, false)
	accept := func(id string, body string, digest string) {
		t.Helper()
		requalify(t, ctx, db, "node-a", qualificationtest.Requalification{ID: id, Generation: "$2", Receipt: "$3::jsonb", ReceiptSHA256: "$4", Args: []any{r.GenerationSHA256, body, digest}})
	}
	r.OperationID = strings.Repeat("b", 32)
	raw, _ := sealRestartReceipt(t, &r)
	accept(r.OperationID, string(raw), strings.Repeat("0", 64))
	check(r, false)
	r.OperationID = strings.Repeat("c", 32)
	raw, digest := sealRestartReceipt(t, &r)
	accept(r.OperationID, string(raw), digest)
	// A valid renewal must not mask a prior live receipt with the wrong digest.
	check(r, false)

	r.HostGeneration.WorkspaceInode++
	r.OperationID = strings.Repeat("d", 32)
	raw, digest = sealRestartReceipt(t, &r)
	accept(strings.Repeat("e", 32), string(raw), digest)
	check(r, false) // receipt names a different challenge

	r.HostGeneration.WorkspaceInode++
	r.OperationID = strings.Repeat("f", 32)
	raw, digest = sealRestartReceipt(t, &r)
	// An explicit empty optional field hashes to the same typed value, but
	// differs from its exact accepted JSONB pair.
	alternate := strings.Replace(string(raw), `"host_generation":{`, `"host_generation":{"workspace_filesystem_uuid":"",`, 1)
	accept(r.OperationID, alternate, digest)
	check(r, false)
	oldID := r.OperationID
	r.OperationID = strings.Repeat("1", 32)
	raw, digest = sealRestartReceipt(t, &r)
	accept(r.OperationID, string(raw), digest)
	compactQualificationForTest(t, ctx, db, oldID, 72*time.Hour)
	check(r, false) // conflicting ledger entry alongside the valid live row

	r.HostGeneration.WorkspaceInode++
	r.OperationID = strings.Repeat("2", 32)
	raw, digest = sealRestartReceipt(t, &r)
	accept(r.OperationID, string(raw), digest)
	check(r, true)
	// Two independent acceptances share a generation. Neither the newest
	// live receipt nor a retained anchor can satisfy an unrelated ID.
	first := r
	r.OperationID = strings.Repeat("3", 32)
	raw, digest = sealRestartReceipt(t, &r)
	accept(r.OperationID, string(raw), digest)
	check(first, true)
	check(r, true)
	absent := r
	absent.OperationID = strings.Repeat("4", 32)
	check(absent, false)
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Generation: "repeat('0',64)"})
	compactQualificationForTest(t, ctx, db, r.OperationID, 72*time.Hour)
	check(r, true)
	check(first, true)
	check(absent, false)
	compactQualificationForTest(t, ctx, db, first.OperationID, 72*time.Hour)
	check(first, false)
	check(r, true)
}
