//go:build integration

package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
)

// Restore (fork) responses carry the fork disclosure of the template: the
// Android disclosure for Android templates and the Linux disclosure for Linux
// templates. An unreadable disclosure is not reported accepted.
func TestRestoreResponseCarriesAndroidForkDisclosure(t *testing.T) {
	f := newEventFixture(t)
	f.handler.machines = machines.NewStore(f.db)
	var user string
	if e := f.db.QueryRowContext(f.ctx, `SELECT id FROM auth_users LIMIT 1`).Scan(&user); e != nil {
		t.Fatal(e)
	}
	policy := strings.Repeat("1", 32)
	if _, e := f.db.ExecContext(f.ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,$2,$1,'lab','{}',repeat('a',64))`, policy, user); e != nil {
		t.Fatal(e)
	}
	shape := hostruntime.AndroidRuntimeShape()
	profile, _ := json.Marshal(shape)
	insert := func(id string, android bool) {
		var raw, sum any
		if android {
			raw, sum = string(profile), shape.SHA256()
		}
		if _, e := f.db.ExecContext(f.ctx, `INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib,runtime_profile,runtime_profile_sha256) VALUES($1,$2,$1,decode(repeat('ab',32),'hex'),$1,'lab',$3,2,4096,2048,12288,12288,$4::jsonb,$5)`, id, user, policy, raw, sum); e != nil {
			t.Fatal(e)
		}
	}
	insert("android-template", true)
	insert("linux-template", false)
	decode := func(w *httptest.ResponseRecorder) map[string]json.RawMessage {
		var body map[string]json.RawMessage
		if e := json.Unmarshal(w.Body.Bytes(), &body); e != nil {
			t.Fatal(e, w.Body.String())
		}
		return body
	}
	restore := func(template, action string, replay bool) *httptest.ResponseRecorder {
		t.Helper()
		m := machines.Machine{ID: "m", TemplateID: template, NodeID: "node-a", Generation: 1,
			OperationID: strings.Repeat("a", 32), CurrentOperationID: strings.Repeat("b", 32)}
		r := httptest.NewRequest("POST", "/", nil).WithContext(f.ctx)
		w, c, typ, trace := captureSnapshotAdmission(r, func(w http.ResponseWriter, r *http.Request) {
			f.handler.writeRestore(w, r, m, replay, action)
		})
		want := telemetry.Correlation{Operation: m.OperationID, Machine: m.ID, Node: m.NodeID, Generation: m.Generation}
		if c != want || typ != action || trace != m.OperationID {
			t.Fatalf("restore correlation %v type %q trace %q", c, typ, trace)
		}
		return w
	}
	w := restore("android-template", "machine.restore", false)
	body := decode(w)
	var d struct {
		Version int      `json:"version"`
		Copied  []string `json:"copied"`
		Reset   []string `json:"reset"`
		Summary string   `json:"summary"`
	}
	if w.Code != 202 || json.Unmarshal(body["fork_disclosure"], &d) != nil || d.Version != 1 || !strings.Contains(strings.Join(d.Copied, ","), "app_credentials_and_tokens") || !strings.Contains(strings.Join(d.Copied, ","), "android_device_identifiers") || !strings.Contains(d.Summary, "Only the platform identity") || body["machine"] == nil {
		t.Fatal("Android fork disclosure missing", w.Code, w.Body.String())
	}
	w = restore("linux-template", "machine.restore.publication", true)
	body = decode(w)
	var linux androidruntime.ForkDisclosure
	if w.Code != 202 || json.Unmarshal(body["fork_disclosure"], &linux) != nil || !reflect.DeepEqual(linux, machines.LinuxForkDisclosure()) || body["machine"] == nil || string(body["replayed"]) != "true" {
		t.Fatal("Linux restore lacks the Linux fork disclosure", w.Code, w.Body.String())
	}
	if strings.Contains(string(body["fork_disclosure"]), "android") || !strings.Contains(linux.Summary, "Forking this Linux machine") || !strings.Contains(strings.Join(linux.Copied, ","), "app_credentials_and_tokens") || !strings.Contains(strings.Join(linux.Reset, ","), "ssh_host_keys") {
		t.Fatal("Linux restore carries the wrong disclosure", w.Body.String())
	}
	w = restore("missing-template", "machine.restore", false)
	if w.Code == 202 || strings.Contains(w.Body.String(), `"machine"`) {
		t.Fatal("restore reported accepted without disclosure evidence", w.Code, w.Body.String())
	}
}

func captureSnapshotAdmission(r *http.Request, next http.HandlerFunc) (*httptest.ResponseRecorder, telemetry.Correlation, string, string) {
	w := httptest.NewRecorder()
	var c telemetry.Correlation
	var typ, trace string
	telemetry.Middleware(next, nil, func(r *http.Request, req *telemetry.Request, _ int, _ time.Duration) {
		c, typ = req.Snapshot()
		trace = telemetry.SpanFrom(r.Context()).Trace
	}).ServeHTTP(w, r)
	return w, c, typ, trace
}

func TestSnapshotDeleteAdmissionCorrelation(t *testing.T) {
	f := newEventFixture(t)
	f.handler.machines = machines.NewStore(f.db)
	var user string
	if err := f.db.QueryRowContext(f.ctx, "SELECT id FROM auth_users LIMIT 1").Scan(&user); err != nil {
		t.Fatal(err)
	}
	ids := seedRecoveryBrowser(t, f.ctx, f.db, f.project, user)
	path := "/v1/projects/" + f.project + "/snapshots/" + ids["ready_snapshot"] + "/delete"
	var original string
	for _, replay := range []bool{false, true} {
		r := httptest.NewRequest("POST", path, strings.NewReader(`{"key":"delete-correlation"}`)).WithContext(f.ctx)
		r.Header.Set("Content-Type", "application/json")
		w, c, typ, trace := captureSnapshotAdmission(r, func(w http.ResponseWriter, r *http.Request) {
			if !f.handler.snapshotRequest(w, r, user) {
				t.Fatal("snapshot delete route not handled")
			}
		})
		var body struct {
			Operation machines.SnapshotOperation `json:"operation"`
			Replayed  bool                       `json:"replayed"`
		}
		if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Replayed != replay {
			t.Fatalf("snapshot delete replay=%t status=%d", replay, w.Code)
		}
		v := body.Operation
		if !replay {
			original = v.OperationID
		}
		want := telemetry.Correlation{Operation: original, Machine: v.Command.SourceMachineID, Node: v.NodeID, Generation: v.Command.SourceGeneration}
		if !telemetry.ValidOperation(original) || v.OperationID != original || typ != "snapshot.delete" || c != want || trace != original {
			t.Fatalf("delete correlation %v type %q trace %q", c, typ, trace)
		}
	}
}
