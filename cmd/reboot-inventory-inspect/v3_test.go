//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TestInspectorReportsTypedV3Refusal: the host registration producer reports
// the typed reboot_registration_v3_unsupported reason for a version 3
// inventory request, before any root is opened and without writing a
// registration or graph artifact (design §7 step 2).
func TestInspectorReportsTypedV3Refusal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires Linux root protected /root")
	}
	dir, e := os.MkdirTemp("/root", "inventory-v3-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	raw, _ := json.Marshal(hostruntime.RecoveryInventoryRequest{Version: hostruntime.RebootRegistrationVersion3, GenerationWorkspaceRole: hostruntime.RecoveryQualificationLane, NodeID: "node", OldGenerations: []hostruntime.HostGeneration{{Version: 1}, {Version: 1}}})
	request := filepath.Join(dir, "request.json")
	if e = os.WriteFile(request, raw, 0600); e != nil {
		t.Fatal(e)
	}
	pin := sha256.Sum256(raw)
	graph := filepath.Join(dir, "graph.json")
	var out bytes.Buffer
	if code := run([]string{"-request", request, "-request-sha256", hex.EncodeToString(pin[:]), "-graph-output", graph}, &out); code == 0 {
		t.Fatal("version 3 inventory accepted")
	}
	var r report
	if e = json.Unmarshal(out.Bytes(), &r); e != nil || r.Status != "refused" || r.Reason != hostruntime.RebootRefusalV3Unsupported {
		t.Fatalf("inspector report %s (%v)", out.String(), e)
	}
	if _, e = os.Lstat(graph); !os.IsNotExist(e) {
		t.Fatal("graph artifact written for a refused version 3 request")
	}
}
