package nodeteardown

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func TestRetainedWarmCheckpoint(t *testing.T) {
	encode := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []string{
		"valid", "no history", "wrong node", "wrong owner", "wrong profile", "wrong head",
		"lost resume", "exit after delete", "unlaunched", "mixed recovery", "unknown field",
		"missing intent", "missing route", "changed alias", "wrong UID", "networked", "restore",
		"unfinished", "wrong base profile",
	} {
		t.Run(tc, func(t *testing.T) {
			owner := strings.Repeat("a", 32)
			at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			profile := strings.Repeat("c", 64)
			limits := hostruntime.FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}
			shape := runtimeprofile.Legacy()
			route := hostruntime.RecoveryFleetRoute{Version: 1, Owner: owner, RuntimeUID: limits.UIDBase, RuntimeGID: limits.GIDBase, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), NetworkMode: "isolated_no_nic", ProfileSHA256: strings.Repeat("b", 64)}
			binding := []byte(fmt.Sprintf(`{"version":1,"profile_sha256":"%s"}`, route.ProfileSHA256))
			switch tc {
			case "wrong base profile":
				route.ProfileSHA256 = profile
			case "wrong UID":
				route.RuntimeUID++
			case "networked":
				route.NetworkMode = "restricted_ipv4_egress"
			case "restore":
				route.RestoreManifestSHA256 = profile
			}
			c := hostruntime.CheckpointCleanupCommand{Version: 1, NodeID: "node", MachineID: strings.Repeat("d", 32), NodeGenerationSHA256: strings.Repeat("e", 64), DiskOwnerOperationID: owner, ProfileSHA256: profile, OperationID: strings.Repeat("f", 32)}
			h := hostruntime.CheckpointDrainHistory{DiskOwnerOperationID: owner, ProfileSHA256: profile, Operations: map[string]hostruntime.CheckpointDrainedOperation{}, CheckpointResumed: map[string]bool{}}
			routes := map[string][]byte{}
			for i := 0; i <= 20; i++ {
				id := owner
				if i > 0 {
					id = fmt.Sprintf("%032x", i)
					h.CheckpointResumed[id] = true
					c.Checkpoints = append(c.Checkpoints, hostruntime.CheckpointPin{CheckpointID: fmt.Sprintf("%032x", 100+i), ManifestSHA256: fmt.Sprintf("%064x", 200+i)})
				}
				route.OperationID, route.CommandSHA256 = id, fmt.Sprintf("%064x", i+1)
				routes[id] = encode(route)
				h.Operations[id] = hostruntime.CheckpointDrainedOperation{CommandSHA256: route.CommandSHA256, ProfileSHA256: profile, StartedAt: at, ExitedAt: at.Add(time.Second)}
				at = at.Add(time.Minute)
			}
			c.StartOperationID, c.StartCommandSHA256 = route.OperationID, route.CommandSHA256
			deleted := hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: profile, DeletedAt: at, RuntimeStopped: true, DisksRemoved: true}
			result := hostruntime.CheckpointCleanupResult{Version: 1, Command: c, Deleted: deleted, CompletedAt: at, ArtifactsRemoved: true}
			intent, completion := encode(c), encode(result)
			switch tc {
			case "no history":
				h = hostruntime.CheckpointDrainHistory{}
			case "wrong node":
				result.Command.NodeID = "other"
				intent, completion = encode(result.Command), encode(result)
			case "wrong owner":
				h.DiskOwnerOperationID = c.MachineID
			case "wrong profile":
				h.ProfileSHA256 = route.ProfileSHA256
			case "wrong head":
				head := h.Operations[c.StartOperationID]
				head.CommandSHA256 = profile
				h.Operations[c.StartOperationID] = head
			case "lost resume":
				delete(h.CheckpointResumed, c.StartOperationID)
			case "exit after delete":
				head := h.Operations[c.StartOperationID]
				head.ExitedAt = at.Add(time.Second)
				h.Operations[c.StartOperationID] = head
			case "unlaunched":
				h.Unlaunched = map[string]string{owner: profile}
			case "mixed recovery":
				h.RecoveredLaunched = map[string]hostruntime.OrdinaryResumeRecoveryResult{owner: {}}
			case "unknown field":
				completion = append([]byte(`{"extra":1,`), completion[1:]...)
			case "missing intent":
				intent = nil
			case "missing route":
				delete(routes, fmt.Sprintf("%032x", 7))
			case "changed alias":
				route.ProfileSHA256 = profile
				routes[c.StartOperationID] = encode(route)
			case "unfinished":
				result.ArtifactsRemoved = false
				completion = encode(result)
			}
			if retainedWarmCheckpoint("node", owner, intent, completion, binding, h, limits, func(id string) []byte { return routes[id] }) != (tc == "valid") {
				t.Fatal("unexpected checkpoint attribution")
			}
		})
	}
}
