//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
)

func TestWarmCleanupAtResumeLimit(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	if err := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: 100000}); err != nil {
		t.Fatal(err)
	}
	p, r, input := warmCleanupTransfer(t, s, db, ctx, cert, start)
	current := start
	for i := 1; i <= fs.MaxWarmCleanupHops; i++ {
		current = warmCleanupCycle(t, s, ctx, cert, current, fmt.Sprintf("warm-%d", i))
	}
	if _, err := s.ReleaseFileTransfer(ctx, p, execProject, start.MachineID, r.ID); err != nil {
		t.Fatal(err)
	}
	cleanup, grant, err := s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, executiongrant.FileStreamReleaseScope, "")
	if err != nil || cleanup.WarmCleanup == nil {
		t.Fatal("warm grant at limit", err)
	}
	w := *cleanup.WarmCleanup
	if len(w.Chain) != fs.MaxWarmCleanupHops || w.Command != *r.Command || w.Target.StartOperationID != current.OperationID || executiongrant.VerifyFileStreamWarmFor(s.signer.PublicKey(), grant, executiongrant.FileStreamWarmReleaseScope, w, grant.Payload.IssuedAt) != nil {
		t.Fatal("wrong maximum chain")
	}
	raw, err := json.Marshal(w)
	if err != nil || len(raw) > fs.MaxWarmCleanupBytes {
		t.Fatal("encoded chain", len(raw), err)
	}
	t.Logf("%d completed resumes, %d bytes", len(w.Chain), len(raw))
	// A release completed at the last supported hop can arrive late.
	hash, err := r.Command.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	receipt := fs.Receipt{Version: 2, TransferID: r.ID, CommandSHA256: hash, State: "released", CompletedAt: time.Now().UTC()}
	last := warmCleanupCycle(t, s, ctx, cert, current, "warm-beyond")
	for _, scope := range []string{executiongrant.FileStreamLookupScope, executiongrant.FileStreamReleaseScope} {
		x, g, err := s.AuthorizeFileTransfer(ctx, p, execProject, start.MachineID, r.ID, scope, "")
		if !errors.Is(err, ErrConflict) || x.WarmCleanup != nil || g.Payload.Scope != "" {
			t.Fatal("unexpected over-limit authority", scope, err)
		}
	}
	if _, _, err = s.FileTransferCleanup(ctx); !errors.Is(err, ErrConflict) {
		t.Fatal("system cleanup accepted over-limit chain", err)
	}
	if _, _, err = s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "successor", input); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatal("hold lost after refusal", err)
	}

	done, err := s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamReleaseScope, fs.Status{Command: *r.Command, State: "released", Receipt: &receipt})
	if err != nil || done.Phase != "released" {
		t.Fatal("late terminal receipt", err)
	}
	next, _, err := s.CreateFileTransfer(ctx, p, execProject, start.MachineID, "successor", input)
	if err != nil || next.ID == r.ID {
		t.Fatal("successor admission after receipt", err)
	}
	var operation string
	if err = db.QueryRowContext(ctx, `SELECT current_operation_id FROM machines WHERE id=$1`, start.MachineID).Scan(&operation); err != nil || operation != last.OperationID {
		t.Fatal("receipt changed current generation", err)
	}
}
