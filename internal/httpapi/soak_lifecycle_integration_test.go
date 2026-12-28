//go:build integration

package httpapi

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/soak"
	"github.com/shapehost/shapebox/internal/userclient"
)

func soakHTTPConfig(t *testing.T, f *eventFixture, seed string) soak.Config {
	t.Helper()
	var template string
	if err := f.db.QueryRowContext(f.ctx, "SELECT template_id FROM machines WHERE id=$1", seed).Scan(&template); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	password := filepath.Join(dir, "password")
	if err := os.WriteFile(password, []byte("long HTTP events password"), 0600); err != nil {
		t.Fatal(err)
	}
	return soak.Config{Origin: f.server.URL, DevLoopback: true, StateDirectory: dir, PasswordFile: password, Email: "events-http@example.test", Project: f.project, Template: template}
}

// Run the soak client against real admissions and machine listings. Only the
// node's command acknowledgements and observations are simulated.
func TestSoakLifecycleAdmissions(t *testing.T) {
	f, seed, _ := terminalRunningFixture(t)
	var der []byte
	if err := f.db.QueryRowContext(f.ctx, "SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'").Scan(&der); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	store := f.handler.machines
	actor, err := f.service.Authenticate(f.ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ConfigureCapacity(f.ctx, actor.User.ID, "node-a", machines.Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 8192}); err != nil {
		t.Fatal(err)
	}
	api, err := soak.NewUserAPI(f.ctx, soakHTTPConfig(t, f, seed), soak.NewRunID())
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	id, create, err := api.Create(f.ctx)
	if err != nil || id == "" || id == seed || create == "" {
		t.Fatal("create", err)
	}
	running := func(operation string) machines.RuntimeObservation {
		t.Helper()
		cmd, err := store.NextCommand(f.ctx, cert)
		if err != nil || cmd == nil || cmd.MachineID != id || cmd.OperationID != operation {
			t.Fatal("command mismatch", err)
		}
		if _, err := store.AckCommand(f.ctx, cert, operation, cmd.SHA256()); err != nil {
			t.Fatal(err)
		}
		obs := terminalRuntimeReport(*cmd, "running", true)
		if _, _, err := store.ObserveRuntime(f.ctx, cert, obs); err != nil {
			t.Fatal(err)
		}
		return obs
	}
	check := func(desired, observed string) {
		t.Helper()
		states, err := api.Machines(f.ctx)
		if err != nil || len(states) != 2 || states[id].Desired != desired || states[id].Observed != observed || states[seed].Observed != "running" {
			t.Fatalf("expected %s/%s, got %s/%s: %v", desired, observed, states[id].Desired, states[id].Observed, err)
		}
	}
	obs := running(create)
	check("running", "running")
	stop, err := api.Act(f.ctx, "stop", id)
	if err != nil || stop == "" {
		t.Fatal("stop", err)
	}
	check("stopped", "running")
	if _, err := store.AuthorizeStop(f.ctx, cert, create, obs.CommandSHA256); err != nil {
		t.Fatal(err)
	}
	end := time.Now().UTC()
	obs.ReportKey = strings.Repeat("4", 32)
	obs.Status.State = "stopped"
	obs.Status.StoppedAt = &end
	obs.Status.Evidence.CleanupVerified = true
	obs.ObservedAt = end
	if _, _, err := store.ObserveRuntime(f.ctx, cert, obs); err != nil {
		t.Fatal(err)
	}
	if done, _, err := store.CompleteStop(f.ctx, cert, machines.StopResult{StopOperationID: stop, CommandSHA256: obs.CommandSHA256, Status: obs.Status}); err != nil || !done.ComputeReleased || !done.ReservationsHeld {
		t.Fatal("stop completion", err)
	}
	check("stopped", "stopped")
	start, err := api.Act(f.ctx, "start", id)
	if err != nil || start == "" || start == create {
		t.Fatal("restart", err)
	}
	running(start)
	check("running", "running")
	suspend, err := api.Act(f.ctx, "suspend", id)
	if err != nil {
		t.Fatal("suspend admission", err)
	}
	var expected string
	if err := f.db.QueryRowContext(f.ctx, "SELECT suspend_operation_id FROM machine_checkpoints WHERE machine_id=$1", id).Scan(&expected); err != nil {
		t.Fatal(err)
	}
	if suspend == "" || suspend != expected {
		t.Fatal("soak lost the admitted suspend operation")
	}
	check("suspended", "running")

	// No worker has claimed discovery. Cancel by checkpoint ID and compare
	// the returned tenant view with the original machine and operation.
	var checkpoint string
	if err := f.db.QueryRowContext(f.ctx, "SELECT id FROM machine_checkpoints WHERE suspend_operation_id=$1", suspend).Scan(&checkpoint); err != nil {
		t.Fatal(err)
	}
	cfg := soakHTTPConfig(t, f, seed)
	client, err := userclient.Open(userclient.Config{Origin: f.server.URL, StateDirectory: filepath.Join(cfg.StateDirectory, "client"), DevLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Login(f.ctx, cfg.Email, "long HTTP events password"); err != nil {
		t.Fatal(err)
	}
	raw, err := client.Mutate(f.ctx, "cancel-discovery", f.project, "checkpoint-cancel", checkpoint)
	if err != nil {
		t.Fatal("cancel discovery", err)
	}
	var reply struct {
		Checkpoint machines.CheckpointOperation `json:"checkpoint"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil || reply.Checkpoint.ID != checkpoint || reply.Checkpoint.MachineID != id || reply.Checkpoint.State != "retired" || reply.Checkpoint.Discovery.Source.SuspendOperationID != suspend {
		t.Fatal("wrong cancellation result", err)
	}
	check("running", "running")
}

// Break the connection only after PostgreSQL has committed the create.
// A report must not claim cleanup for a machine the runner cannot identify.
func TestSoakLostCreateResponse(t *testing.T) {
	var committed atomic.Int32
	f := eventFixtureWithHandler(t, func(f *eventFixture, _ config.Config) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/v1/projects/"+f.project+"/machines" {
				rr := httptest.NewRecorder()
				f.handler.ServeHTTP(rr, r)
				if rr.Code == http.StatusAccepted {
					committed.Add(1)
				}
				panic(http.ErrAbortHandler)
			}
			f.handler.ServeHTTP(w, r)
		})
	})
	_, seed, _ := terminalRunningOn(t, f)
	metrics := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("go_goroutines 1\n"))
	}))
	defer metrics.Close()
	cfg := soakHTTPConfig(t, f, seed)
	cfg.Targets = []soak.Target{{Name: "control-plane", URL: metrics.URL}}
	cfg.OutputDirectory = filepath.Join(cfg.StateDirectory, "run")
	cfg.Workers, cfg.MaxMachines, cfg.Mix.Create = 1, 1, 1
	cfg.Duration.Duration = 10 * time.Second
	cfg.SampleInterval.Duration = time.Second
	cfg.Settle.Duration = time.Millisecond
	cfg.ThinkTime.Duration = time.Millisecond
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	runID := soak.NewRunID()
	api, err := soak.NewUserAPI(f.ctx, cfg, runID)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	rec, err := soak.OpenRecorder(cfg.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	runner := soak.Runner{Cfg: cfg, API: api, Rec: rec, Scraper: soak.NewScraper(nil)}
	report, err := runner.Run(f.ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := f.db.QueryRowContext(f.ctx, "SELECT count(*) FROM machines WHERE project_id=$1 AND id<>$2 AND desired_state='running'", f.project, seed).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if committed.Load() != 1 || count != 1 {
		t.Fatalf("expected one unresolved admission, got %d responses and %d rows", committed.Load(), count)
	}
	replay, err := soak.BuildReport(cfg.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range []soak.Report{report, replay} {
		found := false
		for _, c := range result.Checks {
			if c.Name == "drain_complete" && c.Status == "fail" && c.Final == 1 {
				found = true
			}
		}
		if !found {
			t.Fatal("missing unresolved create in drain report")
		}
	}
}
