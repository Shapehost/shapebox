package localhelper

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
)

type lookupRuntimeFake struct {
	runtimeFake
	failure error
}

func (f *lookupRuntimeFake) Inspect(_ context.Context, id string) (hostruntime.PersistentStatus, error) {
	return hostruntime.PersistentStatus{OperationID: id}, f.failure
}
func TestRuntimeLookupSeparatesAbsenceFromUncertainOwnership(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
		code    int
		found   bool
	}{{"absent", hostruntime.ErrNotFound, 200, false}, {"owned", nil, 200, true}, {"uncertain", hostruntime.ErrRecoveryRequired, 409, false}} {
		t.Run(tc.name, func(t *testing.T) {
			id := strings.Repeat("a", 32)
			h := &runtimeHandler{manager: &lookupRuntimeFake{failure: tc.failure}}
			r := httptest.NewRequest("POST", "/v1/linux-runtime/lookup", strings.NewReader(`{"operation_id":"`+id+`"}`))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Fatal(w.Code, w.Body.String())
			}
			if w.Code == 200 {
				var reply RuntimeLookupResponse
				if json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Found != tc.found || reply.OperationID != id || reply.Found != (reply.Status != nil) {
					t.Fatal(w.Body.String())
				}
			}
		})
	}
}
