package upgradegrant_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Short labels identify individual fields. These bytes test encoding only.
func TestWireV1(t *testing.T) {
	if upgradegrant.Domain != "linux_node_service_upgrade/v1\x00" {
		t.Fatalf("unexpected domain %q", upgradegrant.Domain)
	}
	issued := time.Date(2026, 12, 13, 16, 30, 0, 123456000, time.UTC)
	p := upgradegrant.Payload{
		Version: 1, ID: "grant", KeyID: "key", Class: "ii", NodeID: "node",
		GenerationSHA256: "generation", ManifestSHA256: "manifest", PolicyID: "policy",
		Artifacts:       hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: "helper", Firecracker: "firecracker", Jailer: "jailer", Kernel: "kernel", RootFS: "root", DataDisk: "data"},
		MaintenanceMode: "cordoned", UpgradeAllowed: true, CPSchemaVersion: 99, CPRelease: "1.2.3",
		IssuedAt: issued, ExpiresAt: issued.Add(30 * time.Minute),
	}
	const want = `{"version":1,"id":"grant","key_id":"key","class":"ii","node_id":"node","generation_sha256":"generation","manifest_sha256":"manifest","policy_id":"policy",` +
		`"artifacts":{"architecture":"amd64","helper":"helper","firecracker":"firecracker","jailer":"jailer","kernel":"kernel","rootfs":"root","data_disk":"data"},` +
		`"maintenance_mode":"cordoned","upgrade_allowed":true,"stopped_machines":0,"cp_schema_version":99,"cp_release":"1.2.3","previous_release":"",` +
		`"issued_at":"2026-12-13T16:30:00.123456Z","expires_at":"2026-12-13T17:00:00.123456Z"}`
	raw, err := json.Marshal(p)
	if err != nil || string(raw) != want {
		t.Fatalf("payload bytes %q, err %v", raw, err)
	}
	e := upgradegrant.Envelope{Payload: p, Signature: "signature"}
	raw, err = json.Marshal(e)
	if err != nil || string(raw) != `{"payload":`+want+`,"signature":"signature"}` {
		t.Fatalf("envelope bytes %q, err %v", raw, err)
	}
	var decoded upgradegrant.Envelope
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded != e {
		t.Fatalf("round trip %+v, err %v", decoded, err)
	}
}
