package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Exercise the actual CP watcher and bulk entry, not just gate acquisition:
// cancellation arrives after source receipt discovery while another transfer owns
// the slot. The queued transfer must drain without borrowing that owner's permit.
func TestPublicationQueuedBulkCancellationThroughWatcher(t *testing.T) {
	command := nodePublicationCommand()
	command.Version = 2
	command.PublicationFormat = nodeV2Format()
	cancellation := machines.PublicationCancellation{Command: command, CancelOperationID: strings.Repeat("9", 32), RequestedAt: time.Now().UTC()}
	lookupDone := make(chan struct{})
	watcherPolling := make(chan struct{})
	deliverCancellation := make(chan struct{})
	drained := make(chan struct{})
	var polls, backendCalls, sourceCalls, grantCalls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/publications/cancellation-get":
			if polls.Add(1) == 1 {
				json.NewEncoder(w).Encode(map[string]any{"cancellation": nil})
				return
			}
			close(watcherPolling)
			select {
			case <-deliverCancellation:
			case <-r.Context().Done():
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"cancellation": cancellation})
		case "/v1/nodes/publications/drained":
			select {
			case <-deliverCancellation:
			default:
				t.Error("drain preceded watcher cancellation")
			}
			close(drained)
			// Leave a recoverable drain acknowledgement ambiguity, without claiming
			// helper release. This proves the immutable drained branch survives retry.
			http.Error(w, "injected drain acknowledgement loss", 503)
		case "/v1/nodes/publications/authorize":
			grantCalls.Add(1)
			http.Error(w, "unexpected authority", 500)
		default:
			t.Error("unexpected route", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	c := open()
	defer c.Close()
	ownerRelease, err := c.acquirePublicationTransfer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerRelease()
	state := publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Intent: true}
	if err = c.savePublication(state); err != nil {
		t.Fatal(err)
	}
	settings := publicationBackendSettings{Identity: machines.PublicationBackend{ID: command.BackendID, ConfigSHA256: command.BackendConfigSHA256, Scope: command.BackendScope, Enabled: true}, Open: func(context.Context) (snapshotpublication.Backend, func(), error) {
		backendCalls.Add(1)
		return nil, nil, errors.New("unexpected backend")
	}}
	runtime := PublicationRuntime{Lookup: func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
		close(lookupDone)
		return hostruntime.ExportStatus{}, false, nil
	}, Begin: func(context.Context, string, hostruntime.ExportCommand, executiongrant.Grant) (hostruntime.ExportStatus, error) {
		sourceCalls.Add(1)
		return hostruntime.ExportStatus{}, errors.New("unexpected source")
	}, Reader: func(context.Context, string, hostruntime.ExportCommand, string, func(context.Context) (executiongrant.Grant, error)) (io.ReaderAt, error) {
		sourceCalls.Add(1)
		return nil, errors.New("unexpected read")
	}}
	result := make(chan error, 1)
	go func() { result <- c.flushPublication(ctx, state, settings, runtime, "socket") }()
	wait := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatal("bounded watcher synchronization failed")
		}
	}
	wait(lookupDone)
	wait(watcherPolling)
	if ctx.Err() != nil || len(c.publicationTransfer.slot) != 1 || backendCalls.Load() != 0 || sourceCalls.Load() != 0 || grantCalls.Load() != 0 {
		t.Fatal("queued bulk performed fresh work")
	}
	close(deliverCancellation)
	wait(drained)
	select {
	case err = <-result:
		if err == nil {
			t.Fatal("lost drain reply accepted")
		}
	case <-ctx.Done():
		t.Fatal("queued cancellation did not join")
	}
	if backendCalls.Load() != 0 || sourceCalls.Load() != 0 || grantCalls.Load() != 0 || len(c.publicationTransfer.slot) != 1 {
		t.Fatal("queued cancellation accessed source or released another owner")
	}
	records, err := c.readPublications(ctx)
	if err != nil {
		t.Fatal(err)
	}
	saved := records[command.PublicationID]
	if !saved.Drained || !samePublicationCancellation(saved.Cancellation, &cancellation) || saved.CancelCompletion != nil || saved.CancelHelperReleased != nil {
		t.Fatal("drain identity or hold state changed")
	}
	ownerRelease()
	nextRelease, err := c.acquirePublicationTransfer(ctx)
	if err != nil {
		t.Fatal("permit not reusable", err)
	}
	nextRelease()
	if len(c.publicationTransfer.slot) != 0 {
		t.Fatal("permit leaked")
	}
}
