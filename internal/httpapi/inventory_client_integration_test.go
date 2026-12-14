//go:build integration

package httpapi

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

// This tests presentation of synthetic observations, not teardown or release.
// The store settlement test separately exercises accepted node receipts.
func TestInventoryClientEmptyContinuationDuringDeletion(t *testing.T) {
	checkInventoryContinuation(t, "")
}

// Set SHAPEBOX_INVENTORY_CLI to the absolute path of a built cmd/shapebox
// to exercise flag parsing, saved sessions and the formatter across processes.
func TestInventoryCLIEmptyContinuationDuringDeletion(t *testing.T) {
	checkInventoryContinuation(t, inventoryCLIPath(t))
}

func inventoryCLIPath(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("SHAPEBOX_INVENTORY_CLI")
	if bin == "" {
		t.Skip("set SHAPEBOX_INVENTORY_CLI to a built shapebox executable")
	}
	if !filepath.IsAbs(bin) || filepath.Clean(bin) != bin {
		t.Fatal("SHAPEBOX_INVENTORY_CLI must be a clean absolute path")
	}
	return bin
}

func checkInventoryContinuation(t *testing.T, bin string) {
	t.Helper()
	f, first, _ := terminalRunningFixture(t)
	principal, err := f.service.Authenticate(f.ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	var template string
	if err = f.db.QueryRowContext(f.ctx, "SELECT template_id FROM machines WHERE id=$1", first).Scan(&template); err != nil {
		t.Fatal(err)
	}
	second, _, err := f.handler.machines.Create(f.ctx, principal.User.ID, f.project, "inventory-tail", template)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{first, second.ID}
	slices.Sort(ids)
	// A stale running observation and a durable stopped observation are
	// different. Current describes the evidence, not whether a VM is running.
	if _, err = f.db.ExecContext(f.ctx, "UPDATE machines SET observed_state='running',observed_at=clock_timestamp()-interval '10 minutes' WHERE id=$1", ids[0]); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, "UPDATE machines SET desired_state='deleted',observed_state='stopped' WHERE id=$1", ids[1]); err != nil {
		t.Fatal(err)
	}

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	open := func() *userclient.Client {
		t.Helper()
		c, err := userclient.Open(userclient.Config{Origin: f.server.URL, StateDirectory: filepath.Join(root, "client"), DevLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := open()
	defer func() { c.Close() }()
	if err := c.Login(f.ctx, "events-http@example.test", "long HTTP events password"); err != nil {
		t.Fatal(err)
	}
	get := compatibilityGet(t, f)
	run := inventoryCLI(t, f, bin, root)
	checkCLI := func(api []byte, flags ...string) {
		t.Helper()
		out := run("machines", append([]string{"--project", f.project}, flags...)...)
		// Compare formatted bytes without rounding API numbers through float64.
		decoder := json.NewDecoder(bytes.NewReader(api))
		decoder.UseNumber()
		var doc any
		if err := decoder.Decode(&doc); err != nil {
			t.Fatal(err)
		}
		want, err := json.MarshalIndent(doc, "", "  ")
		if err != nil || !bytes.Equal(out, append(want, '\n')) {
			t.Fatalf("user machines %v: formatted stdout differs from API", flags)
		}
	}
	if bin != "" {
		run("login", "--email", "events-http@example.test", "--password-stdin")
	}

	page := func(view, after, next string, want ...string) []machines.Machine {
		t.Helper()
		path := "/v1/projects/" + f.project + "/machines?limit=1&view=" + view
		if after != "" {
			path += "&after=" + after
		}
		api := get(path, 200)
		client, err := c.MachineInventory(f.ctx, f.project, view, after, 1, true)
		if err != nil {
			t.Fatal(err)
		}
		var a, b machines.InventoryPage
		if json.Unmarshal(api, &a) != nil || json.Unmarshal(client, &b) != nil || !reflect.DeepEqual(a, b) || a.Machines == nil || a.NextAfter != next || len(a.Machines) != len(want) {
			t.Fatal(view, "unexpected API or client page")
		}
		for i, id := range want {
			if a.Machines[i].ID != id || a.Machines[i].ProjectID != f.project {
				t.Fatal(view, "wrong machine or project")
			}
		}
		if bin != "" {
			flags := []string{"--view", view, "--limit", "1"}
			if after != "" {
				flags = append(flags, "--after", after)
			}
			checkCLI(api, flags...)
		}
		return a.Machines
	}
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(f.ctx, "UPDATE machines SET observed_state='deleted' WHERE id=$1", ids[1]); err != nil {
		t.Fatal(err)
	}
	if prior := page("active", "", ids[0], ids[0])[0]; prior.ObservedState != "running" || prior.RuntimeCurrent {
		t.Fatal("stale running observation presented as current")
	}
	pending := page("active", ids[0], "", ids[1])[0]
	if pending.DesiredState != "deleted" || pending.ObservedState != "stopped" || !pending.RuntimeCurrent {
		t.Fatal("pending row misrepresented")
	}
	page("history", "", "")
	c.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	c = open()
	page("active", ids[0], "")
	page("active", "", "", ids[0])
	moved := page("history", "", "", ids[1])[0]
	if moved.ObservedState != "deleted" || !moved.RuntimeCurrent || moved.LifecycleOperationID != pending.LifecycleOperationID {
		t.Fatal("history lost machine state")
	}
	if bin != "" {
		// The default aggregate includes both observations. A cursor alone
		// must be honored even when the caller omits --limit.
		path := "/v1/projects/" + f.project + "/machines?limit=100&view="
		checkCLI(get(path+"all", 200))
		checkCLI(get(path+"active&after="+ids[0], 200), "--view", "active", "--after", ids[0])
		run("logout")
	}
	if err := c.Logout(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func inventoryCLI(t *testing.T, f *eventFixture, bin, root string) func(string, ...string) []byte {
	t.Helper()
	return func(action string, flags ...string) []byte {
		t.Helper()
		args := []string{"user", action, "--origin", f.server.URL, "--dev-loopback", "--state-dir", filepath.Join(root, "cli")}
		cmd := exec.CommandContext(f.ctx, bin, append(args, flags...)...)
		cmd.Dir = root
		cmd.Env = []string{"HOME=" + root}
		if action == "login" {
			cmd.Stdin = strings.NewReader("long HTTP events password\n")
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("user %s: %v", action, err)
		}
		return out
	}
}
