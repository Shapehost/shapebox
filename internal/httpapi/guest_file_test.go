package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPrivateFileEnvelopeHasOwnBoundAndStrictFields(t *testing.T) {
	for _, input := range []string{`{"argv":"` + strings.Repeat("x", 65000) + `"}`, `{"argv":"x","socket":"/foreign"}`, `{"argv":"x"} {}`, `{"argv":"` + strings.Repeat("x", 65536) + `"}`} {
		var out struct {
			Argv string `json:"argv"`
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/v1/nodes/files/complete", strings.NewReader(input))
		ok := decodeFile(w, r, &out)
		if len(input) < 65536 && strings.Count(input, "argv") == 1 && !strings.Contains(input, "socket") && !strings.Contains(input, "} {}") {
			if !ok {
				t.Fatal("bounded private envelope rejected")
			}
		} else if ok {
			t.Fatal("invalid private envelope accepted")
		}
	}
}
