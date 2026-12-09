package machines

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
)

func TestColdOriginRestartCommandBinding(t *testing.T) {
	c := snapshotCommandFixture()
	legacy, _ := json.Marshal(c)
	if strings.Contains(string(legacy), "cold_origin") {
		t.Fatal("legacy wire changed")
	}
	h := strings.Repeat("a", 64)
	a := hostruntime.CheckpointColdOrigin{Version: 1, ColdOperationID: strings.Repeat("b", 32), ColdCommandSHA256: h, ColdMachineCommandSHA256: h, ColdResultSHA256: h, ColdGeneration: 3, TargetProfileSHA256: h, SourceDiskOwnerOperationID: strings.Repeat("c", 32), SourceCleanupOperationID: strings.Repeat("d", 32), SourceCleanupSHA256: h}
	c.OperationID = strings.Repeat("f", 32)
	c.Version = 2
	c.Action = "machine.start"
	c.Generation = 4
	c.PreviousOperationID = a.ColdOperationID
	c.PreviousCommandSHA256 = h
	c.DiskOwnerOperationID = a.ColdOperationID
	c.ColdOrigin = &a
	if !c.Valid() {
		t.Fatal("valid restart refused")
	}
	original := c.SHA256()
	changed := a
	changed.SourceCleanupSHA256 = strings.Repeat("e", 64)
	c.ColdOrigin = &changed
	if !c.Valid() || c.SHA256() == original {
		t.Fatal("collection anchor not bound")
	}
	c.ColdOrigin = &a
	c.DiskOwnerOperationID = a.SourceDiskOwnerOperationID
	if c.Valid() {
		t.Fatal("original source owner accepted")
	}
	c.DiskOwnerOperationID = a.ColdOperationID
	c.Generation = a.ColdGeneration
	if c.Valid() {
		t.Fatal("generation reused")
	}
	c.Generation = 4
	c.Version = 1
	if c.Valid() {
		t.Fatal("cold anchor accepted on generic creation")
	}
}
