package nodeclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
)

type openTrace struct {
	snapshotpublication.Backend
	mu   sync.Mutex
	keys []string
}

func (o *openTrace) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	o.mu.Lock()
	o.keys = append(o.keys, key)
	o.mu.Unlock()
	return o.Backend.Open(ctx, key)
}

// SEC-11 (node command path). A restore command that would make a project B
// machine import project A's publication is refused on the node: a command
// that mixes projects is invalid before the backend is opened, and a
// self-consistent command for project B that names A's publication ID resolves
// only under B's prefix and gets the unknown answer, before any restore
// authority is requested or any helper call or scratch write happens.
func TestPublicationRestoreForeignProjectCommandNeverReadsForeignObjects(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		for _, mode := range []string{"mixed", "consistent"} {
			command, backend := publicationRestoreFixture(t, v2)
			owner := command.RestoreProjectID
			const attacker = "tenant-b"
			switch mode {
			case "mixed":
				command.RestoreProjectID = attacker
			case "consistent":
				source := *command.PublicationRestore
				source.Snapshot.Command.ProjectID = attacker
				command.PublicationRestore = &source
				command.RestoreProjectID = attacker
				command.SnapshotManifestSHA256 = source.Snapshot.SHA256()
				if !command.Valid() {
					t.Fatal("fixture: consistent project B command invalid")
				}
			}
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error(mode, "requested authority", r.URL.Path)
				http.Error(w, "unexpected", 500)
			}))
			c := open()
			trace := &openTrace{Backend: backend}
			var opened int
			settings := publicationBackendSettings{
				Identity: machines.PublicationBackend{ID: command.PublicationRestore.BackendID, ConfigSHA256: command.PublicationRestore.BackendConfigSHA256, Scope: command.PublicationRestore.BackendScope, Enabled: true},
				Open: func(context.Context) (snapshotpublication.Backend, func(), error) {
					opened++
					return trace, func() {}, nil
				},
			}
			helperCalled := func(string) { t.Error(mode, "helper called") }
			runtime := PublicationRestoreRuntime{
				Lookup: func(context.Context, string, machines.Command) (hostruntime.PublicationImportStatus, bool, error) {
					return hostruntime.PublicationImportStatus{}, false, nil
				},
				Begin: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
					helperCalled("begin")
					return hostruntime.PublicationImportStatus{}, errors.New("unexpected")
				},
				Writer: func(context.Context, string, machines.Command, string, func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error) {
					helperCalled("writer")
					return nil, errors.New("unexpected")
				},
				Seal: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error) {
					helperCalled("seal")
					return hostruntime.PublicationImportStatus{}, errors.New("unexpected")
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := c.importPublicationBytes(ctx, command, settings, runtime, "socket")
			cancel()
			c.Close()
			switch mode {
			case "mixed":
				if !errors.Is(err, machines.ErrInvalid) || opened != 0 {
					t.Fatal(v2, mode, err, opened)
				}
			case "consistent":
				if !errors.Is(err, snapshotpublication.ErrNotFound) || opened != 1 || len(trace.keys) != 1 {
					t.Fatal(v2, mode, err, opened, trace.keys)
				}
			}
			for _, key := range trace.keys {
				if !strings.HasPrefix(key, "projects/"+attacker+"/") || strings.HasPrefix(key, "projects/"+owner+"/") {
					t.Fatal(v2, mode, "opened", key)
				}
			}
		}
	}
}
