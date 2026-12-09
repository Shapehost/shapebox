package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSnapshotRecoveryHumanCurrentCharges(t *testing.T) {
	raw := []byte(`{"project_id":"p","publications":[{"publication":{"id":"pub","state":"released","remote_reserved_mib":999},"storage_label":"Independent storage (unqualified)","remote_reserved_mib":17,"staging_reserved_mib":0,"actions":{"cancel":{"eligible":false,"reason":"Already verified"}}}],"snapshots":[{"snapshot":{"id":"s","state":"deleted"},"local_available":false,"local_reserved_mib":0}]}`)
	var out bytes.Buffer
	if e := printSnapshotRecovery(&out, raw); e != nil {
		t.Fatal(e)
	}
	s := out.String()
	for _, want := range []string{"verified; source export released", "Current remote reservation: 17 MiB", "local available false", "off-host durability NOT qualified", "Already verified"} {
		if !strings.Contains(s, want) {
			t.Fatal(s)
		}
	}
	if strings.Contains(s, "999") {
		t.Fatal("historical amount displayed as current", s)
	}
}
