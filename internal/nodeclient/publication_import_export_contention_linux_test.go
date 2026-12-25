package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// Exercise both reconcilers on one node. The first restore holds the transfer
// slot through seal while an export reaches its receipt lookup and watcher.
func TestPublicationImportExportContention(t *testing.T) {
	t.Run("backoff", func(t *testing.T) { runPublicationContention(t, false) })
	t.Run("cancellation", func(t *testing.T) { runPublicationContention(t, true) })
}

func runPublicationContention(t *testing.T, cancelExport bool) {
	first, second, store := publicationRestorePairFixture(t)
	restore, h := newPublicationRestorePairHarness(t, store, first, second)
	command := nodePublicationCommand()
	command.BackendConfigSHA256 = first.PublicationRestore.BackendConfigSHA256
	f := newPublishBackoffFixtureForCommand(t, command)
	f.backend.Backend = store
	f.backend.putError = snapshotstore.ErrStorageFull

	// Reuse the fixtures' signed responses. Only the combined client below
	// runs workers, owns journals under test and opens the shared backend.
	var lookedUp atomic.Bool
	poll := make(chan struct{})
	var once sync.Once
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := f.c
		if strings.HasPrefix(r.URL.Path, "/v1/nodes/publication-restores/") {
			target = restore
		}
		if r.URL.Path == "/v1/nodes/publications/cancellation-get" && lookedUp.Load() {
			once.Do(func() {
				f.cancel.Store(cancelExport)
				close(poll)
			})
		}
		var in, out json.RawMessage
		if json.NewDecoder(r.Body).Decode(&in) != nil || target.execPost(r.Context(), r.URL.Path, in, &out) != nil {
			http.Error(w, "fixture request failed", http.StatusServiceUnavailable)
			return
		}
		w.Write(out)
	}))
	c := open()
	defer c.Close()
	c.cfg.PublicationReconciliation = true
	c.cfg.HelperSocket = "/tmp/test-helper"
	c.publicationPublishClock = f.c.publicationPublishClock
	c.publicationRuntime = f.c.publicationRuntime
	c.publicationRestoreRuntime = restore.publicationRestoreRuntime
	seedPublicationRestore(t, c, first)
	seedPublicationRestore(t, c, second)

	var active atomic.Int32
	if err := c.SetPublicationBackend(f.c.publicationBackend.Identity, func(context.Context) (snapshotpublication.Backend, func(), error) {
		if active.Add(1) != 1 {
			t.Error("overlapping import and export sessions")
		}
		return f.backend, func() { active.Add(-1) }, nil
	}); err != nil {
		t.Fatal(err)
	}
	lookup := c.publicationRuntime.Lookup
	c.publicationRuntime.Lookup = func(ctx context.Context, socket string, cmd hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
		status, found, err := lookup(ctx, socket, cmd)
		lookedUp.Store(true)
		return status, found, err
	}
	sealing, resume := make(chan struct{}), make(chan struct{})
	seal := c.publicationRestoreRuntime.Seal
	c.publicationRestoreRuntime.Seal = func(ctx context.Context, socket string, cmd machines.Command, grant executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
		if cmd.OperationID == first.OperationID {
			close(sealing)
			select {
			case <-resume:
			case <-ctx.Done():
				return hostruntime.PublicationImportStatus{}, ctx.Err()
			}
		}
		return seal(ctx, socket, cmd, grant)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	start := func(run func(context.Context) error) <-chan error {
		done := make(chan error, 1)
		workers.Go(func() { done <- run(ctx) })
		return done
	}
	imported := start(c.ReconcilePublicationRestores)
	select {
	case <-sealing:
	case err := <-imported:
		t.Fatal("first restore ended before seal", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	calls := f.backend.calls.Load()
	exported := start(c.ReconcilePublications)
	select {
	case <-poll:
	case err := <-exported:
		t.Fatal("export ended before watcher poll", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if cancelExport {
		if err := <-exported; err == nil || f.drained.Load() != 1 {
			t.Fatal("expected queued cancellation with lost drain reply", err)
		}
		records, err := c.readPublications(ctx)
		if err != nil || !records[command.PublicationID].Drained || len(c.publicationPublishFailures) != 0 {
			t.Fatal("queued cancellation lost its drain or scheduled a byte retry", err)
		}
	}
	if active.Load() != 1 || len(c.publicationTransfer.slot) != 1 || f.backend.calls.Load() != calls || f.reads.Load() != 0 {
		t.Fatal("queued export disturbed the active restore")
	}
	close(resume)
	if err := <-imported; err != nil || h.seals[first.OperationID] != 1 || string(h.sealed[first.OperationID]) != "rooAdatA" {
		t.Fatal("first restore failed", err)
	}
	if !cancelExport {
		if err := <-exported; !errors.Is(err, snapshotstore.ErrStorageFull) || f.reads.Load() == 0 || f.complete.Load() != 0 || !c.publicationPublishDeferred(command.PublicationID) {
			t.Fatal("manifest refusal did not defer the export", err)
		}
		f.backend.refuseManifest.Store(false)
		calls = f.backend.calls.Load()
		reads := f.reads.Load()
		if err := c.ReconcilePublications(ctx); !errors.Is(err, errPublicationPublishDeferred) || f.backend.calls.Load() != calls || f.reads.Load() != reads {
			t.Fatal("deferred export retried bulk work", err)
		}
	}
	if err := c.ReconcilePublicationRestores(ctx); err != nil || h.seals[second.OperationID] != 1 || string(h.sealed[second.OperationID]) != "rooBdatB" {
		t.Fatal("second restore could not reuse the slot", err)
	}
	if !cancelExport {
		f.advance(publicationPublishBackoff(1))
		if err := c.ReconcilePublications(ctx); err != nil || f.complete.Load() != 1 || len(c.publicationPublishFailures) != 0 {
			t.Fatal("export did not recover once after backoff", err)
		}
	} else if f.complete.Load() != 0 || f.reads.Load() != 0 {
		t.Fatal("canceled export read or completed")
	}
	if active.Load() != 0 || len(c.publicationTransfer.slot) != 0 {
		t.Fatal("transfer session or permit leaked")
	}
}
