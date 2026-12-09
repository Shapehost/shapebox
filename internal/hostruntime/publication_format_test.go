package hostruntime

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"strings"
	"testing"
)

func TestPublicationFormatIdentityAndLegacyWire(t *testing.T) {
	c := exportTestCommand()
	raw, _ := json.Marshal(c)
	if strings.Contains(string(raw), "publication_format") || !c.Valid() || c.EffectiveManifestVersion() != 1 {
		t.Fatal("legacy bytes changed")
	}
	legacyHash := c.SHA256()
	if legacyHash != "ac7495a9edb1e1594bfdec08bb9ea2de330ff74d8f6ae4cf1813c006b5d0cb84" {
		t.Fatal("legacy export golden hash changed", legacyHash)
	}
	v := PublicationFormat{Version: 2, Format: snapshotexport.FormatV2, EncoderProfile: snapshotexport.EncoderProfileV2}
	c.PublicationFormat = &v
	if c.Valid() {
		t.Fatal("v1 envelope accepted selector")
	}
	c.Version = 2
	if !c.Valid() || c.SHA256() == legacyHash || c.EffectiveManifestVersion() != 2 {
		t.Fatal("v2 not bound")
	}
	status := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "prepared"}
	if !status.ValidFor(c) {
		t.Fatal("journal wrapper incompatible")
	}
	other := c
	other.PublicationFormat = &PublicationFormat{Version: 2, Format: v.Format, EncoderProfile: "unknown"}
	if other.Valid() || status.ValidFor(other) {
		t.Fatal("format substitution accepted")
	}
	c.PublicationFormat = nil
	if c.Valid() {
		t.Fatal("v2 envelope inferred selector")
	}
	c.Version = 1
	if c.SHA256() != legacyHash {
		t.Fatal("legacy hash drift")
	}
}
