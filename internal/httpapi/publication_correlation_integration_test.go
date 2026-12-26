//go:build integration

package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/telemetry"
)

// Cancellation and revocation have their own operation IDs. A replay
// must identify the request being repeated, even after a later action.
func TestPublicationAdmissionCorrelation(t *testing.T) {
	for _, scenario := range []string{"cancel", "retention"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAuthzFixture(t)
			pub := f.resources["publication"]
			post := func(path, action string, replay bool) {
				t.Helper()
				route := "/v1/projects/" + f.projectA + "/publications/" + pub + "/" + path
				r := httptest.NewRequest("POST", route, strings.NewReader(`{"key":"correlation-`+path+`"}`)).WithContext(f.ctx)
				r.Header.Set("Content-Type", "application/json")
				w, c, typ, trace := captureSnapshotAdmission(r, func(w http.ResponseWriter, r *http.Request) {
					if !f.h.publicationRequest(w, r, f.owner.id) {
						t.Fatal("route not handled")
					}
				})
				var body struct {
					Replayed *bool `json:"replayed"`
				}
				if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Replayed == nil || *body.Replayed != replay {
					t.Fatalf("%s replay=%v status=%d", path, replay, w.Code)
				}
				var id string
				if err := f.db.QueryRowContext(f.ctx, "SELECT id FROM operations WHERE project_id=$1 AND action=$2 AND idempotency_key=$3", f.projectA, action, "correlation-"+path).Scan(&id); err != nil {
					t.Fatal(err)
				}
				if typ != action || trace != id || c != (telemetry.Correlation{Operation: id, Node: "node-a"}) {
					t.Fatalf("%s correlation %v type %q trace %q", path, c, typ, trace)
				}
			}
			if scenario == "cancel" {
				post("cancel", "snapshot.publish.cancel", false)
				post("cancel", "snapshot.publish.cancel", true)
				return
			}
			if _, err := f.db.ExecContext(f.ctx, "UPDATE snapshot_publications SET state='released',dispatch_started_at=clock_timestamp() WHERE id=$1", pub); err != nil {
				t.Fatal(err)
			}
			post("delete", "snapshot.publication.delete", false)
			post("delete-revoke", "snapshot.publication.delete.revoke", false)
			post("delete-revoke", "snapshot.publication.delete.revoke", true)
			post("delete", "snapshot.publication.delete", true)
		})
	}
}
