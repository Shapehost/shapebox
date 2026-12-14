package httpapi

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestSnapshotRestorePrerequisiteReason(t *testing.T) {
	for _, tc := range []struct {
		err  error
		body string
	}{
		{fmt.Errorf("restore: %w", machines.ErrSnapshotInitramfsRequired), `{"error":"no_capacity","reason":"snapshot_initramfs_required"}`},
		{machines.ErrNoCapacity, `{"error":"no_capacity"}`},
	} {
		w := httptest.NewRecorder()
		machineError(w, tc.err)
		if w.Code != 409 || w.Body.String() != tc.body+"\n" {
			t.Fatalf("got %d %q, want 409 %s", w.Code, w.Body.String(), tc.body)
		}
	}
}
