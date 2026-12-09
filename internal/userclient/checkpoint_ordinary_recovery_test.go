package userclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"time"
)

func ordinaryRecoverySpec() []byte {
	value := machines.OrdinaryResumeRecoveryAdmission{ExpectedOwnership: checkpoint.Ownership{Version: 1, CheckpointID: strings.Repeat("a", 32), ManifestSHA256: strings.Repeat("b", 64), Phase: "resume_claimed", Revision: 2, SourceExit: &checkpoint.ExitProof{}, Resume: &checkpoint.ResumeIdentity{}}, HistoricalHelperSHA256: strings.Repeat("c", 64), HistoricalProvenanceSHA256: strings.Repeat("d", 64)}

	value.ResumeOperationID = strings.Repeat("e", 32)
	value.ResumeCommandSHA256 = strings.Repeat("f", 64)
	value.RecoveryHelperSHA256 = strings.Repeat("a", 64)
	object := hostruntime.ObjectIdentity{Device: 1, Inode: 2}
	value.Prepared = hostruntime.PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: value.ResumeOperationID, CommandSHA256: value.ResumeCommandSHA256, ProfileSHA256: strings.Repeat("b", 64), RuntimeProfileSHA256: strings.Repeat("c", 64), NetworkMode: "isolated_no_nic", RuntimeUID: 200000, RuntimeGID: 200000, BootID: "12345678-1234-1234-1234-123456789abc", Helper: hostruntime.ProcessIdentity{PID: 100, StartTicks: 1000}, Work: object, Jail: object, RootDisk: object, DataDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 3}, Cgroup: object, Namespace: object, RootSize: 4096, DataSize: 4096, PreparedAtUTC: time.Now().UTC()}
	preparedSHA, _ := value.Prepared.SHA256()
	value.Launched = hostruntime.LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: preparedSHA, OperationID: value.ResumeOperationID, Process: hostruntime.ProcessIdentity{PID: 200, StartTicks: 2000}, Executable: object, LaunchedAt: value.Prepared.PreparedAtUTC}
	raw, _ := json.Marshal(value)
	return raw
}
func TestOrdinaryRecoveryUserExactDurableReplayAndRevocation(t *testing.T) {
	var bodies []string
	revoked := false
	lost := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1/projects/project/machines/"+strings.Repeat("e", 32)+"/checkpoint-ordinary-resume-recover" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("wrong typed authority")
		}
		var body json.RawMessage
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid body")
		}
		bodies = append(bodies, string(body))
		if lost {
			lost = false
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
			return
		}
		if revoked {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		w.Write([]byte(`{"checkpoint":{"id":"retirement"},"replayed":true}`))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	ctx := context.Background()
	if e := c.Login(ctx, "admin@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	raw := ordinaryRecoverySpec()
	machine := strings.Repeat("e", 32)
	if _, e := c.RecoverOrdinaryResume(ctx, "retire-one", "project", machine, raw); e == nil {
		t.Fatal("lost response credited")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	if _, e := c.RecoverOrdinaryResume(ctx, "retire-one", "project", machine, raw); e != nil {
		t.Fatal(e)
	}
	revoked = true
	if _, e := c.RecoverOrdinaryResume(ctx, "retire-one", "project", machine, raw); e == nil {
		t.Fatal("cached success bypassed revocation")
	}
	if len(bodies) != 3 || bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatal("exact replay lost", len(bodies))
	}
	var altered machines.OrdinaryResumeRecoveryAdmission
	json.Unmarshal(raw, &altered)
	altered.HistoricalProvenanceSHA256 = strings.Repeat("f", 64)
	other, _ := json.Marshal(altered)
	if _, e := c.RecoverOrdinaryResume(ctx, "retire-one", "project", machine, other); e == nil {
		t.Fatal("changed inputs reused key")
	}
	for _, bad := range [][]byte{[]byte(`null`), []byte(`{} {}`), []byte(strings.Repeat("x", 65537)), []byte(`{"key":"caller-selected"}`)} {
		if _, e := c.RecoverOrdinaryResume(ctx, "invalid", "project", machine, bad); e == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if len(bodies) != 3 {
		t.Fatal("invalid requests reached server")
	}
}
