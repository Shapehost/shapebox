package localhelper

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// CKP-113: the node settles a refused lookup of a superseded op only on the
// helper's 409. Every other status, and a nil rejection, is not ownership
// uncertainty; the error text stays "helper probe rejected".
func TestHelperRejectionOwnershipUncertainOnlyOn409(t *testing.T) {
	for status, want := range map[int]bool{http.StatusConflict: true, http.StatusBadRequest: false, http.StatusForbidden: false, http.StatusNotFound: false, http.StatusInternalServerError: false, http.StatusServiceUnavailable: false} {
		w := httptest.NewRecorder()
		http.Error(w, "runtime ownership uncertain", status)
		err := fmt.Errorf("wrapped: %w", newHelperRejection(w.Result()))
		var refusal interface{ OwnershipUncertain() bool }
		if !errors.As(err, &refusal) || refusal.OwnershipUncertain() != want {
			t.Fatal(status, want)
		}
		if errors.Unwrap(err).Error() != "helper probe rejected" {
			t.Fatal(err)
		}
	}
	var nilRejection *HelperRejection
	if nilRejection.OwnershipUncertain() {
		t.Fatal("nil rejection")
	}
}
