//go:build integration

package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/androidruntime"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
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
	r := httptest.NewRequest("POST", "/", nil).WithContext(f.ctx)
	w := httptest.NewRecorder()
	f.handler.writeRestore(w, r, machines.Machine{ID: "m", TemplateID: "android-template"}, false)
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
	w = httptest.NewRecorder()
	f.handler.writeRestore(w, r, machines.Machine{ID: "m", TemplateID: "linux-template"}, true)
	body = decode(w)
	var linux androidruntime.ForkDisclosure
	if w.Code != 202 || json.Unmarshal(body["fork_disclosure"], &linux) != nil || !reflect.DeepEqual(linux, machines.LinuxForkDisclosure()) || body["machine"] == nil || string(body["replayed"]) != "true" {
		t.Fatal("Linux restore lacks the Linux fork disclosure", w.Code, w.Body.String())
	}
	if strings.Contains(string(body["fork_disclosure"]), "android") || !strings.Contains(linux.Summary, "Forking this Linux machine") || !strings.Contains(strings.Join(linux.Copied, ","), "app_credentials_and_tokens") || !strings.Contains(strings.Join(linux.Reset, ","), "ssh_host_keys") {
		t.Fatal("Linux restore carries the wrong disclosure", w.Body.String())
	}
	w = httptest.NewRecorder()
	f.handler.writeRestore(w, r, machines.Machine{ID: "m", TemplateID: "missing-template"}, false)
	if w.Code == 202 || strings.Contains(w.Body.String(), `"machine"`) {
		t.Fatal("restore reported accepted without disclosure evidence", w.Code, w.Body.String())
	}
}
