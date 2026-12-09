//go:build linux

package serviceinstall

// SEC-65: runtime hostile record cases (hostpathtest.RunRecords) for the
// service-install forwarding drain's runtime records: the guest file journal
// and the stopped status it binds, read through drainedWorkspace, the
// verifier forwarding recovery runs over the installed workspace.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func sec65Refused(err error) bool {
	return errors.Is(err, ErrRecoveryRequired) || errors.Is(err, errUnprotectedPath) || hostpathtest.KernelRefusal(err)
}

// sec65DrainedWorkspace builds an installed workspace whose owner has one
// completed guest file put after a clean stop, and returns the named record.
func sec65DrainedWorkspace(record string) func(t *testing.T) hostpathtest.Record {
	return func(t *testing.T) hostpathtest.Record {
		workspace := hostpathtest.NewRoot(t)
		owner := filepath.Join(workspace, "fleet", strings.Repeat("a", 32))
		files := filepath.Join(owner, "guest-files")
		persistent := filepath.Join(owner, "persistent")
		for _, p := range []string{filepath.Join(workspace, "fleet"), owner, files, persistent} {
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		id, start, sha := strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 64)
		host := time.Now().UTC().Add(-time.Minute)
		began, ended := host.Add(-2*time.Minute), host.Add(30*time.Second)
		intent := forwardingFileIntent{1, id, sha, start, host, host.Add(time.Hour)}
		stopped := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: start, CommandSHA256: sha, ProfileSHA256: sha, State: "stopped", StartedAt: began, StoppedAt: &ended, Evidence: hostruntime.Evidence{CleanupVerified: true}}
		content := []byte("non-secret fixture payload")
		result := guestfile.Result{Version: 1, FileID: id, CommandSHA256: sha, Status: "completed", Size: len(content), ContentSHA256: guestfile.ContentHash(content), StartedAt: host.Add(-time.Second), CompletedAt: host}
		paths := map[string]string{"intent": filepath.Join(files, id+".intent.json"), "result": filepath.Join(files, id+".result.json"), "stopped": filepath.Join(persistent, start+".stopped.json")}
		for name, v := range map[string]any{"intent": intent, "result": result, "stopped": stopped} {
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(paths[name], raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return hostpathtest.Record{Root: workspace, Target: paths[record], Nlink: true, Refused: sec65Refused, Read: func() error {
			return drainedWorkspace(context.Background(), workspace)
		}}
	}
}

func sec65DrainReaders() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "guest-file-intent", NeedsRoot: true, Build: sec65DrainedWorkspace("intent")},
		{Name: "guest-file-result", NeedsRoot: true, Build: sec65DrainedWorkspace("result")},
		{Name: "stopped-status", NeedsRoot: true, Build: sec65DrainedWorkspace("stopped")},
	}
}

func TestSEC65HostileRecordsRefusedByForwardingDrain(t *testing.T) {
	hostpathtest.RunRecords(t, sec65DrainReaders())
}
