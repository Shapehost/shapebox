//go:build integration

package checkpointpublication

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/rolesplittest"
)

// Model the controller's independent progress pin outside the scratch
// filesystem. No helper gets a database connection. Force a new backend for
// each read to exclude any dependency on connection-local state.
func TestImportProgressPostgres(t *testing.T) {
	db := rolesplittest.New(t).Owner
	db.SetMaxIdleConns(0)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.ExecContext(ctx, `CREATE TABLE import_progress(
  attempt text PRIMARY KEY, pin text NOT NULL, progress bytea NOT NULL, seal bytea,
  CHECK (octet_length(progress) BETWEEN 1 AND 4096),
  CHECK (seal IS NULL OR octet_length(seal) BETWEEN 1 AND 4096),
  CHECK (pin=encode(sha256(progress),'hex')))`)
	must(err)
	const update = `UPDATE import_progress SET pin=$3,progress=$4,seal=$5
 WHERE attempt=$1 AND pin=$2 AND seal IS NULL`
	exerciseImportStage(t, func(previous string, next, seal []byte) importScratch {
		t.Helper()
		var p importProgress
		must(json.Unmarshal(next, &p))
		id, pin := p.Binding.AttemptID, sumBytes(next)
		if previous == "" {
			_, err := db.ExecContext(ctx, "INSERT INTO import_progress VALUES($1,$2,$3,NULL)", id, pin, next)
			must(err)
		} else {
			r, err := db.ExecContext(ctx, update, id, previous, pin, next, seal)
			must(err)
			n, err := r.RowsAffected()
			must(err)
			if n != 1 {
				t.Fatal("missing progress commit")
			}
			// A delayed writer may still have the prior pin. It cannot replace
			// the accepted state even if the acknowledgement was lost.
			for _, stale := range []string{previous, pin} {
				if stale == pin && seal == nil {
					continue
				}
				replacement := []byte("stale")
				r, err := db.ExecContext(ctx, update, id, stale, sumBytes(replacement), replacement, nil)
				must(err)
				n, err := r.RowsAffected()
				must(err)
				if n != 0 {
					t.Fatal("accepted stale or post-seal write")
				}
			}
		}
		var scratch importScratch
		must(db.QueryRowContext(ctx, "SELECT pin,progress,seal FROM import_progress WHERE attempt=$1", id).Scan(&scratch.ProgressSHA256, &scratch.Progress, &scratch.Seal))
		if scratch.ProgressSHA256 != pin || !bytes.Equal(scratch.Progress, next) || !bytes.Equal(scratch.Seal, seal) {
			t.Fatal("progress or seal changed on reload")
		}
		return scratch
	})
}
