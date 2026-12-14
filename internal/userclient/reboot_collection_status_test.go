package userclient

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestRebootCollectionStatusRejectsUnboundReplies(t *testing.T) {
	machine, operation := strings.Repeat("a", 32), strings.Repeat("b", 32)
	ok := fmt.Sprintf(`{"project_id":"p","machine_id":"%s","operation_id":"%s","status":"succeeded"}`, machine, operation)
	for name, raw := range map[string]string{
		"project":   strings.Replace(ok, `"p"`, `"foreign"`, 1),
		"machine":   strings.Replace(ok, machine, operation, 1),
		"operation": strings.Replace(ok, operation, machine, 1),
		"state":     strings.Replace(ok, "succeeded", "pending", 1),
		"type":      strings.Replace(ok, `"succeeded"`, "true", 1),
		"missing":   strings.Replace(ok, `,"status":"succeeded"`, "", 1),
		"alias":     strings.Replace(ok, "status", "Status", 1),
		"extra":     strings.Replace(ok, "{", `{"receipt":"private",`, 1),
		"duplicate": strings.Replace(ok, "{", `{"sta\u0074us":"running",`, 1),
		"trailing":  ok + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				fmt.Fprint(w, raw)
			}))
			defer server.Close()
			c := openTest(t, server.URL, privateDir(t))
			defer c.Close()
			if err := c.Login(t.Context(), "x@y.z", "pw"); err != nil {
				t.Fatal(err)
			}
			got, err := c.RebootCollectionStatus(t.Context(), "p", machine, operation)
			if err == nil || got != (machines.RebootCollectionStatus{}) || strings.Contains(err.Error(), "private") {
				t.Fatal("returned unverified collection status")
			}
		})
	}
}
