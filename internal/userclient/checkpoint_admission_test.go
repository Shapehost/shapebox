package userclient

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func checkpointAdmissionFixture(action string) string {
	id, machine := "checkpoint1", "target1"
	if action == "checkpoint-collect" || action == "checkpoint-cancel" {
		id, machine = "target1", "machine1"
	}
	source := `"source":{"machine_id":"` + machine + `","project_id":"project1","start_operation_id":"start","suspend_operation_id":"suspend"}`
	fields := map[string]string{
		"suspend":                  `"state":"discovering"`,
		"resume":                   `"resume_command":{"action":"machine.resume","machine_id":"target1","operation_id":"op","checkpoint_resume":{"identity":{"operation_id":"op"},"manifest":{` + source + `,"checkpoint_id":"checkpoint1"}}}`,
		"checkpoint-abort":         `"abort_command":{"operation_id":"op","resume":{"identity":{"operation_id":"prior"},"manifest":{` + source + `,"checkpoint_id":"checkpoint1"}}}`,
		"checkpoint-suspend-abort": `"suspend_abort":{"operation_id":"op"}`,
		"checkpoint-cancel":        `"state":"retired"`,
		"checkpoint-collect":       `"collect_command":{"machine_id":"machine1","operation_id":"op","target":{"manifest":{` + source + `,"checkpoint_id":"target1"}}}`,
		"checkpoint-delete":        `"cleanup_command":{"machine_id":"target1","operation_id":"op","checkpoints":[{"checkpoint_id":"older"},{"checkpoint_id":"checkpoint1"}]}`,
	}[action]
	return `{"checkpoint":{"id":"` + id + `","project_id":"project1","machine_id":"` + machine + `","discovery":{"checkpoint_id":"` + id + `",` + source + `},` + fields + `},"replayed":true}`
}

func TestCheckpointAdmissionIdentity(t *testing.T) {
	for _, action := range []string{"suspend", "resume", "checkpoint-abort", "checkpoint-suspend-abort", "checkpoint-collect", "checkpoint-cancel", "checkpoint-delete"} {
		t.Run(action, func(t *testing.T) {
			valid := func(s string) bool { return validMachineAdmission("project1", action, "target1", []byte(s), nil) }
			good := checkpointAdmissionFixture(action)
			if !valid(good) || !valid(strings.Replace(good, `"replayed":true`, `"replayed":false`, 1)) {
				t.Fatal("valid response rejected")
			}
			if strings.Contains(good, `"manifest"`) && valid(strings.Replace(good, `"manifest":{"source":{"machine_id":"`, `"manifest":{"source":{"machine_id":"other`, 1)) {
				t.Fatal("foreign manifest")
			}
			if action == "suspend" && valid(strings.Replace(strings.Replace(good, "discovering", "retired", 1), "true", "false", 1)) {
				t.Fatal("fresh suspend must start in discovery")
			}
			for _, bad := range []string{
				`{"accepted":true}`,
				strings.Replace(good, "project1", "other", 1),
				strings.Replace(good, "target1", "other", 1),
				strings.Replace(good, `"checkpoint_id":"`, `"checkpoint_id":"other`, 1),
				strings.Replace(good, `"machine_id":"`, `"machine_id":"other`, 1),
				strings.Replace(good, `"suspend_operation_id":"suspend"`, `"suspend_operation_id":"start"`, 1),
				strings.Replace(good, `"id":`, `"ID":"ambiguous","id":`, 1),
				strings.Replace(good, `,"replayed":true`, "", 1),
				strings.Replace(good, `"replayed":true`, `"replayed":null`, 1),
				strings.Replace(good, `"replayed":true`, `"deletion":{}`, 1),
			} {
				if valid(bad) {
					t.Fatal("invalid checkpoint response accepted", bad)
				}
			}
			if strings.Contains(good, `"op"`) && valid(strings.Replace(good, `"op"`, `"suspend"`, 1)) {
				t.Fatal("accepted suspend operation as follow-up")
			}
			switch action {
			case "resume":
				if valid(strings.Replace(good, `"op"`, `"other"`, 1)) {
					t.Fatal("resume identity mismatch")
				}
			case "checkpoint-abort":
				if valid(strings.Replace(good, `"prior"`, `"op"`, 1)) {
					t.Fatal("abort reused resume operation")
				}
			case "checkpoint-cancel":
				if valid(strings.Replace(good, "retired", "discovering", 1)) {
					t.Fatal("discovery is still active")
				}
			case "checkpoint-delete":
				if valid(strings.Replace(good, `"checkpoint1"}]`, `"other"}]`, 1)) {
					t.Fatal("cleanup excludes selected checkpoint")
				}
				fenced := strings.Replace(checkpointAdmissionFixture("suspend"), "discovering", "damage_fenced", 1)
				if !valid(fenced) || valid(checkpointAdmissionFixture("suspend")) {
					t.Fatal("operator disposal reply")
				}
			}
		})
	}
}

func TestCheckpointAdmissionLostReplyAndRetainedScope(t *testing.T) {
	good := checkpointAdmissionFixture("resume")
	bad := strings.Replace(good, "project1", "other", 1)
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Method == http.MethodGet {
			io.WriteString(w, `{"can_manage":true}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, body)
		w.WriteHeader(http.StatusAccepted)
		if len(bodies) == 1 {
			io.WriteString(w, bad)
			return
		}
		io.WriteString(w, good)
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if err := c.Login(t.Context(), "a@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	mutate := func() ([]byte, error) { return c.Mutate(t.Context(), "retry", "project1", "resume", "target1") }
	if data, err := mutate(); err == nil || data != nil {
		t.Fatal("foreign reply accepted")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	for range 2 {
		if data, err := mutate(); err != nil || string(data) != good {
			t.Fatal("expected original reply", err)
		}
	}
	var p pendingRequest
	if err := c.store.read("request-retry.json", &p); err != nil {
		t.Fatal(err)
	}
	p.Response = []byte(bad)
	if err := c.store.write("request-retry.json", p); err != nil {
		t.Fatal(err)
	}
	if data, err := mutate(); err == nil || data != nil {
		t.Fatal("foreign retained reply accepted")
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("unexpected POST count or changed request")
	}
}
