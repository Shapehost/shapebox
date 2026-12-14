package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckpointColdExplicitAcknowledgmentAndStableRetry(t *testing.T) {
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if r.Method == "GET" {
			w.Write([]byte(`{"can_manage":true}`))
			return
		}
		if r.URL.Path != "/v1/projects/project1/machines/machine1/checkpoint-cold-recover" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("scope")
		}
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, b)
		if len(bodies) == 1 {
			http.Error(w, "lost", 503)
			return
		}
		w.Write(coldAdmissionFixture(""))
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	if e := c.Login(context.Background(), "a@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.ColdRecoverCheckpoint(context.Background(), "request1", "project1", "machine1", false); e == nil || len(bodies) != 0 {
		t.Fatal("implicit acknowledgment")
	}
	if _, e := c.Mutate(context.Background(), "request1", "project1", "checkpoint-cold-recover", "machine1"); e == nil || len(bodies) != 0 {
		t.Fatal("generic mutation bypass")
	}
	if _, e := c.ColdRecoverCheckpoint(context.Background(), "request1", "project1", "machine1", true); e == nil {
		t.Fatal("lost reply hidden")
	}
	c.Close()
	c = openTest(t, server.URL, dir)
	defer c.Close()
	if _, e := c.ColdRecoverCheckpoint(context.Background(), "request1", "project1", "machine1", true); e != nil {
		t.Fatal(e)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("request changed")
	}
	var body map[string]any
	if json.Unmarshal(bodies[0], &body) != nil || body["acknowledge_process_loss"] != true {
		t.Fatal("ack absent")
	}
}

func coldAdmissionFixture(field string) []byte {
	cold := map[string]any{"identity": map[string]string{"operation_id": "boot"}}
	recovery := map[string]any{
		"project_id": "project1", "machine_id": "machine1", "operation_id": "boot", "checkpoint_id": "cp",
		"command": map[string]any{"action": "machine.checkpoint.cold-recover", "machine_id": "machine1", "operation_id": "boot", "checkpoint_cold_recovery": cold},
	}
	if field != "" {
		recovery[field] = map[string]any{"operation_id": "cleanup", "cold": cold}
	}
	raw, _ := json.Marshal(map[string]any{"cold_recovery": recovery, "replayed": true})
	return raw
}

func TestColdAdmissionRequiresMatchingOperation(t *testing.T) {
	for action, field := range map[string]string{
		"checkpoint-cold-recover":           "",
		"checkpoint-cold-dispose":           "disposal_command",
		"checkpoint-cold-recover-uncertain": "launch_recovery_command",
		"checkpoint-cold-recover-contained": "contained_recovery_command",
	} {
		t.Run(action, func(t *testing.T) {
			valid := func(raw []byte) bool { return validMachineAdmission("project1", action, "machine1", raw, nil) }
			good := coldAdmissionFixture(field)
			if !valid(good) {
				t.Fatal("valid replay refused")
			}
			for _, bad := range [][]byte{
				[]byte(`{"cold_recovery":{"operation_id":"accepted"}}`),
				bytes.Replace(good, []byte("project1"), []byte("other"), 1),
				bytes.Replace(good, []byte("machine1"), []byte("other"), 1),
				bytes.Replace(good, []byte("boot"), []byte("other"), 1),
				bytes.Replace(good, []byte("cp"), nil, 1),
			} {
				if valid(bad) {
					t.Fatalf("accepted %s", bad)
				}
			}
			if field != "" && (valid(coldAdmissionFixture("")) || valid(bytes.Replace(good, []byte("cleanup"), []byte("boot"), 1))) {
				t.Fatal("original boot passed for cleanup")
			}
		})
	}
}
