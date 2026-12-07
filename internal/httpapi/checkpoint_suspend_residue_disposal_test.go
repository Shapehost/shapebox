package httpapi

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/machines"
)

// CKP-105 S5b: a project writer's refused R4 disposal answers the typed 403;
// every other unauthorized answer stays the unknown one.
func TestPlatformOperatorRequiredAnswer(t *testing.T) {
	for err, want := range map[error]string{
		machines.ErrPlatformOperatorRequired:                            `{"error":"platform_operator_required"}`,
		fmt.Errorf("wrapped: %w", machines.ErrPlatformOperatorRequired): `{"error":"platform_operator_required"}`,
		machines.ErrUnauthorized:                                        `{"error":"unauthorized"}`,
	} {
		w := httptest.NewRecorder()
		machineError(w, err)
		if w.Code != 403 || strings.TrimSpace(w.Body.String()) != want {
			t.Fatalf("%v: %d %s", err, w.Code, w.Body.String())
		}
	}
}
