package machines

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"strings"
	"testing"
)

func compressedPublicationFormat() *hostruntime.PublicationFormat {
	return &hostruntime.PublicationFormat{Version: snapshotexport.VersionV2, Format: snapshotexport.FormatV2, EncoderProfile: snapshotexport.EncoderProfileV2}
}
func TestPublicationFormatLegacyRequestAndHardGate(t *testing.T) {
	b := PublicationBackend{ID: "store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	old, _ := json.Marshal(struct {
		SnapshotID string             `json:"snapshot_id"`
		Backend    PublicationBackend `json:"backend"`
	}{"snapshot", b})
	current, _ := json.Marshal(publicationAdmissionRequest{SnapshotID: "snapshot", Backend: b})
	if string(old) != string(current) {
		t.Fatal("legacy request identity changed")
	}
	v2 := compressedPublicationFormat()
	encoded, _ := json.Marshal(publicationAdmissionRequest{SnapshotID: "snapshot", Backend: b, PublicationFormat: v2})
	if string(encoded) == string(old) {
		t.Fatal("selector omitted from request identity")
	}
	if e := publicationFormatAdmission(nil); e != nil {
		t.Fatal(e)
	}
	if e := publicationFresh(context.Background(), nil, SnapshotPublication{PublicationFormat: v2}, b); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("fresh export allowed", e)
	}
	if e := publicationRestoreAuthority(context.Background(), nil, Command{PublicationRestore: &hostruntime.PublicationRestoreSource{PublicationFormat: v2}}); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("fresh restore allowed", e)
	}
	copy := clonePublicationFormat(v2)
	copy.EncoderProfile = "unknown"
	if samePublicationFormat(copy, v2) || samePublicationFormat(nil, v2) || !samePublicationFormat(nil, nil) {
		t.Fatal("selector binding")
	}
}
