package serviceinstall

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"strings"
	"testing"
)

func TestPreviewRelayDefaultAndExplicitRuntimeGate(t *testing.T) {
	raw, err := json.Marshal(nodeclient.Config{})
	if err != nil || strings.Contains(string(raw), "preview_relay") {
		t.Fatal("legacy config changed")
	}
	if err := validateRuntimeNode(Plan{}, nodeclient.Config{}); err != nil {
		t.Fatal(err)
	}
	if validateRuntimeNode(Plan{}, nodeclient.Config{PreviewRelay: true}) == nil {
		t.Fatal("preview without runtime accepted")
	}
	p := publicationPlanFixture(t)
	c := nodeclient.Config{PreviewRelay: true, HelperSocket: "/run/helper.sock", LifecycleReconciliation: true, RuntimeReconciliation: true, AutoQualification: p.Config.Runtime.QualificationReserve != nil}
	if validateRuntimeNode(p, c) == nil {
		t.Fatal("profile without explicit preview ports accepted")
	}
	raw, err = json.Marshal(c)
	if err != nil || !strings.Contains(string(raw), `"preview_relay":true`) {
		t.Fatal("explicit relay lost")
	}
}

func TestPreviewProfileExplicitSortedBound(t *testing.T) {
	for _, raw := range []string{`{}`, `{"preview_ports":[]}`, `{"preview_ports":[0]}`, `{"preview_ports":[8080,8080]}`, `{"preview_ports":[8081,8080]}`, `{"preview_ports":[1,2,3,4,5,6,7,8,9]}`} {
		if validatePreviewProfile([]byte(raw)) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	if err := validatePreviewProfile([]byte(`{"preview_ports":[8080,8081]}`)); err != nil {
		t.Fatal(err)
	}
}
