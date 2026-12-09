package serviceinstall

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"strings"
	"testing"
)

func TestDesktopRelayRequiresExplicitRuntimeWithoutChangingDefault(t *testing.T) {
	p := Plan{}
	if validateRuntimeNode(p, nodeclient.Config{}) != nil {
		t.Fatal("legacy changed")
	}
	if validateRuntimeNode(p, nodeclient.Config{DesktopRelay: true}) == nil {
		t.Fatal("desktop accepted without explicit runtime")
	}
	raw, _ := json.Marshal(nodeclient.Config{})
	if strings.Contains(string(raw), "desktop_relay") {
		t.Fatal("default bytes gained desktop")
	}
	p = publicationPlanFixture(t)
	c := nodeclient.Config{DesktopRelay: true, AutoQualification: p.Config.Runtime.QualificationReserve != nil}
	if e := validateRuntimeNode(p, c); e != nil {
		t.Fatal(e)
	}
	raw, _ = json.Marshal(c)
	if !strings.Contains(string(raw), `"desktop_relay":true`) {
		t.Fatal("desktop mode lost")
	}
}

func TestFileStreamRelayRequiresExplicitRuntime(t *testing.T) {
	if validateRuntimeNode(Plan{}, nodeclient.Config{FileStreamRelay: true}) == nil {
		t.Fatal("file stream without runtime")
	}
	p := publicationPlanFixture(t)
	if e := validateRuntimeNode(p, nodeclient.Config{FileStreamRelay: true, AutoQualification: p.Config.Runtime.QualificationReserve != nil}); e != nil {
		t.Fatal(e)
	}
}
