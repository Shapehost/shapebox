package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/allowretryfixture"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// T23 and T22 (HTTP half): the largest retried receipt fits the result
// route's 16 KiB request bound and the CP's 32 KiB marshal bound and decodes
// strictly; a malformed record decodes but AcceptQualification's ErrInvalid
// is a 400 invalid_request, which the node defers (#606).
func TestQualificationResultCarriesLargestRetryRecord(t *testing.T) {
	r := allowretryfixture.LargestReceipt()
	if !r.ValidQualificationEvidence() {
		t.Fatal("fixture")
	}
	body, _ := json.Marshal(r)
	t.Logf("largest retried receipt: %d bytes", len(body))
	if len(body) > 16384 {
		t.Fatal("over the result bound", len(body))
	}
	w := httptest.NewRecorder()
	var decoded hostruntime.Receipt
	if !decode(w, httptest.NewRequest("POST", "/v1/nodes/qualification/result", bytes.NewReader(body)), &decoded) || !reflect.DeepEqual(decoded, r) || !decoded.ValidQualificationEvidence() {
		t.Fatal("result decode", w.Code, w.Body.String())
	}
	allowretryfixture.Malformed(&r)
	body, _ = json.Marshal(r)
	if !decode(httptest.NewRecorder(), httptest.NewRequest("POST", "/v1/nodes/qualification/result", bytes.NewReader(body)), &decoded) || decoded.ValidQualificationEvidence() {
		t.Fatal("malformed record")
	}
	w = httptest.NewRecorder()
	nodeError(w, enrollment.ErrInvalid)
	if w.Code != 400 || !bytes.Contains(w.Body.Bytes(), []byte("invalid_request")) {
		t.Fatal(w.Code, w.Body.String())
	}
}
