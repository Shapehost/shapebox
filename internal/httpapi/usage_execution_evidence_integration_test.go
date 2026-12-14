//go:build integration

package httpapi

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/machines"
)

// Exercise the browser boundary with a real session. Never print a response
// body here. A successful read can contain private job output.
func TestExecutionEvidenceVisibilityAndReplay(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	// terminalRunningFixture stores its synthetic leaf in DER form.
	var der []byte
	if err := f.db.QueryRowContext(f.ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	inventory := "/v1/projects/" + f.project + "/machines"
	base := inventory + "/" + machine + "/exec-jobs"
	const start = `{"key":"evidence-request","argv":["/bin/echo","private-argument"],"env":["VALUE=private-value"],"cwd":"/","max_runtime_ms":120000,"tail_bytes":4}`
	call := func(path, body string, status int, out any) {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		r := httptest.NewRequest(method, f.server.URL+path, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: f.handler.cookie, Value: f.token})
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", f.server.URL)
			r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
		}
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s status %d, want %d with no-store", method, path, w.Code, status)
		}
		for _, forbidden := range []string{"private-argument", "private-value", "evidence-request", `"command_private"`, `"requester_user_id"`, `"argv"`, `"env"`} {
			if bytes.Contains(w.Body.Bytes(), []byte(forbidden)) {
				t.Fatal("private command fields in response")
			}
		}
		if strings.HasPrefix(path, inventory+"?") && (bytes.Contains(w.Body.Bytes(), []byte(`"observation"`)) || bytes.Contains(w.Body.Bytes(), []byte(`"stdout"`))) {
			t.Fatal("job output disclosed in inventory")
		}
		if status >= 400 {
			var refusal map[string]string
			code := map[int]string{403: "unauthorized", 409: "conflict"}[status]
			if json.Unmarshal(w.Body.Bytes(), &refusal) != nil || len(refusal) != 1 || refusal["error"] != code {
				t.Fatal("unexpected refusal or additional fields")
			}
			return
		}
		if json.Unmarshal(w.Body.Bytes(), out) != nil {
			t.Fatal("invalid evidence response")
		}
	}
	type admission struct {
		Job      machines.ExecJobRecord
		Replayed bool
	}
	var admitted admission
	call(base, start, 202, &admitted)
	job := admitted.Job
	if admitted.Replayed || job.ID == "" || job.ProjectID != f.project || job.MachineID != machine || job.State != "pending" || job.MaxRuntimeMS != 120000 || job.Observation != nil {
		t.Fatal("wrong admission metadata")
	}
	path := base + "/" + job.ID
	s := f.handler.machines
	if _, err := s.AuthorizeExecJob(f.ctx, cert, job.ID, job.CommandSHA256, guestexecjob.ActionStart); err != nil {
		t.Fatal(err)
	}
	code := 17
	obs := guestexecjob.Observation{Version: 1, JobID: job.ID, CommandSHA256: job.CommandSHA256, State: guestexecjob.StateExited, ExitCode: &code, Stdout: []byte("tail"), StdoutBytes: 1048579, Truncated: true, AgentEpoch: strings.Repeat("a", 32), ElapsedMS: 1250, ObservedAt: time.Now().UTC()}
	if _, err := s.ReportExecJob(f.ctx, cert, job.ID, job.CommandSHA256, obs); err != nil {
		t.Fatal(err)
	}
	// An acknowledged final report cannot replace the original exit.
	code = 0
	if _, err := s.ReportExecJob(f.ctx, cert, job.ID, job.CommandSHA256, obs); err != nil {
		t.Fatal(err)
	}
	// Recreate the store against the same schema with no in-memory state.
	f.handler.machines = machines.NewStore(f.db)
	var replay admission
	call(base, start, 202, &replay)
	if !replay.Replayed || replay.Job.ID != job.ID || replay.Job.StartOperationID != job.StartOperationID || replay.Job.State != "exited" || replay.Job.FinishedAt == nil {
		t.Fatal("retry lost the original terminal job")
	}
	observed := replay.Job.Observation
	if observed == nil || observed.ExitCode == nil || *observed.ExitCode != 17 || observed.ElapsedMS != 1250 || !observed.Truncated || string(observed.Stdout) != "tail" || observed.StdoutBytes != 1048579 {
		t.Fatal("elapsed milliseconds, exit or byte counts changed")
	}
	call(base, strings.Replace(start, "120000", "120001", 1), 409, nil)
	call(base+"/"+strings.Repeat("0", 32), "", 403, nil)
	call(strings.Replace(path, machine, strings.Repeat("0", 32), 1), "", 403, nil)
	call(strings.Replace(path, f.project, strings.Repeat("0", 32), 1), "", 403, nil)
	// A platform administrator loses job visibility on downgrade to viewer.
	role := func(value string) {
		t.Helper()
		if _, err := f.db.ExecContext(f.ctx, `UPDATE project_memberships SET role=$1 WHERE project_id=$2`, value, f.project); err != nil {
			t.Fatal(err)
		}
	}
	role("viewer")
	var page machines.InventoryPage
	call(inventory+"?id="+machine, "", 200, &page)
	if len(page.Machines) != 1 || page.Machines[0].CurrentOperationID != job.StartOperationID {
		t.Fatal("viewer lost inventory identity")
	}
	call(path, "", 403, nil)
	call(base, start, 403, nil)
	call(path+"/cancel", "{}", 403, nil)
	role("operator")
	// Expiry hides output before physical purge. Replaying a retained request
	// key must never start another process or restore expired evidence.
	if _, err := f.db.ExecContext(f.ctx, `UPDATE machine_exec_jobs SET issued_at=issued_at-interval '10 hours',expires_at=expires_at-interval '10 hours',private_until=private_until-interval '10 hours' WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	var expired machines.ExecJobRecord
	call(path, "", 200, &expired)
	if expired.ID != job.ID || expired.Observation != nil || expired.State != "exited" {
		t.Fatal("status disclosed expired output or lost outcome")
	}
	if n, err := f.handler.machines.PurgeExecJobPrivate(f.ctx, 16); err != nil || n != 1 {
		t.Fatal("private purge", n, err)
	}
	var after admission
	call(base, start, 202, &after)
	if !after.Replayed || after.Job.ID != job.ID || after.Job.Observation != nil || after.Job.State != "exited" {
		t.Fatal("replay restored private evidence or created another job")
	}
	var count int
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM machine_exec_jobs WHERE project_id=$1`, f.project).Scan(&count); err != nil || count != 1 {
		t.Fatal("unexpected retained row count", count, err)
	}
}

func TestUsageEvidenceReservationUnits(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	// The synthetic template has 256 MiB guest RAM, 512 MiB overhead,
	// 256 MiB data disk and a 512 MiB snapshot budget.
	var cpus, memory, disk int64
	if err := f.db.QueryRowContext(f.ctx, `SELECT vcpus,memory_mib,disk_mib FROM machine_reservations
 WHERE machine_id=$1 AND project_id=$2 AND released_at IS NULL AND compute_released_at IS NULL AND disk_released_at IS NULL`, machine, f.project).Scan(&cpus, &memory, &disk); err != nil {
		t.Fatal(err)
	}
	if cpus != 1 || memory != 768 || disk != 768 {
		t.Fatalf("reservation %d vCPU, %d MiB RAM, %d MiB disk", cpus, memory, disk)
	}
	// Inventory is a current observation, not an interval feed.
	get := compatibilityGet(t, f)
	var page machines.InventoryPage
	if json.Unmarshal(get("/v1/projects/"+f.project+"/machines?id="+machine, 200), &page) != nil || len(page.Machines) != 1 || page.Machines[0].RuntimeStartedAt == nil || page.Machines[0].RuntimeStoppedAt != nil {
		t.Fatal("expected current open runtime observation")
	}
	var missing map[string]string
	if json.Unmarshal(get("/v1/projects/"+f.project+"/usage", 404), &missing) != nil || missing["error"] != "not_found" {
		t.Fatal("review new usage API contract")
	}
}
