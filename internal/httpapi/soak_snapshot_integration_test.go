//go:build integration

package httpapi

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/soak"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Exercise the soak poller against the real HTTP responses. The fixture has
// no node worker, so an admitted deletion must stay pending and retain disk.
func TestSoakUserAPISnapshotRecovery(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	token, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.IssueBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	const email = "soak-snapshots@example.test"
	password, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := svc.RedeemBootstrap(ctx, token, email, password, "Soak snapshots")
	if err != nil {
		t.Fatal(err)
	}
	projects, err := svc.Projects(ctx, admin.SessionToken)
	if err != nil || len(projects) != 1 {
		t.Fatal("expected one fixture project", err)
	}
	project := projects[0].ID
	ids := seedRecoveryBrowser(t, ctx, db, project, admin.User.ID)
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	addr := server.Listener.Addr().String()
	cfg := recoveryBrowserConfig(t, addr, "https://"+addr)
	server.Config.Handler, err = NewWithMachines(svc, cfg, nil, machines.NewStore(db))
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()

	// userclient refuses symlinks in any state directory component.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	passwordFile := filepath.Join(dir, "password")
	if err = os.WriteFile(passwordFile, []byte(password+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	api, err := soak.NewUserAPI(ctx, soak.Config{
		Origin: server.URL, CAFile: ca, Project: project, Email: email,
		PasswordFile: passwordFile, StateDirectory: dir,
	}, "snapshot")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()

	// Recovery is a separate userclient read outside the soak API. Compare
	// both sessions before and after the soak client's delete requests.
	reader, err := userclient.Open(userclient.Config{
		Origin: server.URL, CAFile: ca, StateDirectory: filepath.Join(dir, "reader"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err = reader.Login(ctx, email, password); err != nil {
		t.Fatal(err)
	}
	check := func(readyState string) {
		t.Helper()
		data, err := reader.Get(ctx, project, "snapshot-recovery", "")
		if err != nil {
			t.Fatal(err)
		}
		var view machines.SnapshotRecoveryView
		if err = json.Unmarshal(data, &view); err != nil || view.ProjectID != project || len(view.Snapshots) != 4 || len(view.Publications) != 4 {
			t.Fatal("unexpected recovery catalog", err)
		}
		items := make(map[string]machines.SnapshotRecoveryItem)
		for _, item := range view.Snapshots {
			items[item.Snapshot.ID] = item
		}
		for key, want := range map[string]string{
			"ready_snapshot": readyState, "held_snapshot": "ready", "deleted_snapshot": "deleted", "stale_snapshot": "ready",
		} {
			state, err := api.SnapshotState(ctx, ids[key])
			item := items[ids[key]]
			if err != nil || state != want || item.Snapshot.State != want || item.LocalAvailable != (want == "ready") {
				t.Fatalf("%s expected %s, poll %q, recovery %q, available %t, error %v", key, want, state, item.Snapshot.State, item.LocalAvailable, err)
			}
		}
		held, target := items[ids["held_snapshot"]], items[ids["ready_snapshot"]]
		if held.TransferReferences != 1 || held.Actions["delete"].Eligible ||
			target.Actions["delete"].Eligible != (readyState == "ready") || target.LocalReservedMiB != 256 {
			t.Fatal("unexpected transfer hold, deletion eligibility or disk reservation")
		}
	}
	check("ready")
	_, err = api.DeleteSnapshot(ctx, ids["held_snapshot"])
	var refusal *userclient.APIError
	if !errors.As(err, &refusal) || refusal.Status != http.StatusConflict || refusal.Code != "conflict" {
		t.Fatal("expected conflict deleting a snapshot held by a transfer", err)
	}
	op, err := api.DeleteSnapshot(ctx, ids["ready_snapshot"])
	if err != nil {
		t.Fatal(err)
	}
	check("deleting")
	var expected string
	if err := db.QueryRowContext(ctx, "SELECT operation_id FROM snapshot_operations WHERE snapshot_id=$1 AND action='delete'", ids["ready_snapshot"]).Scan(&expected); err != nil {
		t.Fatal(err)
	}
	if op == "" || op != expected {
		t.Fatal("soak lost the admitted deletion operation")
	}
}
