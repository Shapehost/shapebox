package userclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func retirementSpec() []byte {
	value := ResumeRetirementInput{ExpectedOwnership: checkpoint.Ownership{Version: 1, CheckpointID: strings.Repeat("a", 32), ManifestSHA256: strings.Repeat("b", 64), Phase: "resume_claimed", Revision: 2, SourceExit: &checkpoint.ExitProof{}, Resume: &checkpoint.ResumeIdentity{}}, HistoricalHelperSHA256: strings.Repeat("c", 64), HistoricalProvenanceSHA256: strings.Repeat("d", 64)}
	raw, _ := json.Marshal(value)
	return raw
}
func TestRetirementUserExactDurableReplayAndRevocation(t *testing.T) {
	var bodies []string
	revoked := false
	lost := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1/projects/project/machines/"+strings.Repeat("e", 32)+"/checkpoint-resume-retire" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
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
	raw := retirementSpec()
	machine := strings.Repeat("e", 32)
	if _, e := c.RetireCheckpointResume(ctx, "retire-one", "project", machine, raw); e == nil {
		t.Fatal("lost response credited")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	if _, e := c.RetireCheckpointResume(ctx, "retire-one", "project", machine, raw); e != nil {
		t.Fatal(e)
	}
	revoked = true
	if _, e := c.RetireCheckpointResume(ctx, "retire-one", "project", machine, raw); e == nil {
		t.Fatal("cached success bypassed revocation")
	}
	if len(bodies) != 3 || bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatal("exact replay lost", len(bodies))
	}
	var altered ResumeRetirementInput
	json.Unmarshal(raw, &altered)
	altered.HistoricalProvenanceSHA256 = strings.Repeat("f", 64)
	other, _ := json.Marshal(altered)
	if _, e := c.RetireCheckpointResume(ctx, "retire-one", "project", machine, other); e == nil {
		t.Fatal("changed inputs reused key")
	}
	for _, bad := range [][]byte{[]byte(`null`), []byte(`{} {}`), []byte(strings.Repeat("x", 65537)), []byte(`{"key":"caller-selected"}`)} {
		if _, e := c.RetireCheckpointResume(ctx, "invalid", "project", machine, bad); e == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if len(bodies) != 3 {
		t.Fatal("invalid requests reached server")
	}
}
