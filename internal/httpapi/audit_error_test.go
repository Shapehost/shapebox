package httpapi

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
)

// SEC-07 fail closed (design §4.1, Q11): a held chain head reaches every
// machine route, browser or node, as audit.ErrHeadBusy and must answer the
// retryable 503 temporarily_unavailable. The node client retries a 5xx with
// its journaled receipt (nodeclient RequestError.Retryable), and the browser
// keeps its idempotency key on any error; a 4xx would instead end the
// node's delivery or tell the user the request was refused.
func TestMachineErrorAnswersHeldAuditHeadAsRetryable503(t *testing.T) {
	for _, err := range []error{audit.ErrHeadBusy, fmt.Errorf("receipt: %w", audit.ErrHeadBusy)} {
		w := httptest.NewRecorder()
		machineError(w, err)
		if w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"error":"temporarily_unavailable"}` {
			t.Fatalf("%v: %d %s", err, w.Code, w.Body.String())
		}
	}
}
