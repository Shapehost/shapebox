package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func rollbackFixture(n int) rollbackComparison {
	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	digest := func(b string) string { return strings.Repeat(b, 64) }
	g := hostruntime.HostGeneration{
		Version: 1, BootID: "12345678-1234-1234-1234-123456789abc", Architecture: "amd64", Kernel: "fixture",
		MachineIDHash: digest("1"), CPUIdentitySHA256: digest("2"), HelperSHA256: digest("3"), ProfileSHA256: digest("4"),
		PreflightPolicySHA256: digest("5"),
		Artifacts:             &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: digest("3"), Firecracker: digest("6"), Jailer: digest("7"), Kernel: digest("8"), RootFS: digest("9"), DataDisk: digest("a")},
		WorkspaceInode:        10, WorkspaceDevice: 1, FilesystemType: 1, CgroupDevice: 2, CgroupInode: 3,
	}
	before := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}
	g.CgroupInode++
	after := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}
	times := make([]time.Time, n)
	for i := range times {
		times[i] = at.Add(time.Duration(i) * time.Second)
	}
	h := upgradegrant.RollbackHeartbeatRegistration{
		Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Sequence: 5, Intent: at, RollbackIntent: times[n-1],
		Expires: at.Add(time.Minute), SourceGeneration: before.SHA256, Generation: after.SHA256,
		IssuerHeadSHA256: digest("5"), RollbackIntentSHA256: digest("6"),
		Binding: upgradegrant.ReplayBinding{FromReceiptSHA256: digest("7"), PlanSHA256: digest("8"), AuthorizationSHA256: digest("9")},
	}
	e := upgradegrant.Completion{
		Version: 1, Class: "ii", Ready: "not_claimed", StageTimes: times,
		FromGenerationSHA256: before.SHA256, ToGenerationSHA256: after.SHA256,
		FromManifestSHA256: digest("a"), ToManifestSHA256: digest("b"),
		Files: []upgradegrant.ReceiptFile{
			{Path: "/etc/shapebox-services/preflight.json", SHA256: digest("c"), Device: 1, Inode: 1, Mode: 0600},
			{Path: "/etc/systemd/system/shapebox-helper.service", SHA256: digest("d"), Device: 1, Inode: 2, Mode: 0644},
			{Path: "/etc/systemd/system/shapebox-node.service", SHA256: digest("e"), Device: 1, Inode: 3, Mode: 0644},
			{Path: "/opt/shapebox-services/releases/" + digest("f") + "/node-agent", SHA256: digest("f"), Device: 1, Inode: 4, Mode: 0555},
		},
	}
	r := upgradegrant.RollbackReceipt{
		UnverifiedReceipt: upgradegrant.UnverifiedReceipt{
			Binding: h.Binding, Stages: append(upgradegrant.CompletedStages()[:n-1], "rollback_intent"),
			LastStageSHA256: h.RollbackIntentSHA256, Outcome: "rolled_back", Evidence: e,
		},
		RestoredCgroupInode: g.CgroupInode, VerifiedAt: at.Add(15 * time.Second),
	}
	id := strings.Repeat("b", 32)
	return rollbackComparison{
		Version: 1, Receipt: r, Registration: h, Node: h.Node, MarkerAbsent: true,
		Confirmation: upgradegrant.RollbackHeartbeatConfirmation{Registration: h, Invocation: id, AcceptedAt: at.Add(12 * time.Second)},
		Before:       before, After: after, PriorInvocation: strings.Repeat("c", 32), Invocation: id,
		InventoryBefore: digest("a"), InventoryAfter: digest("b"), DuplicateCheck: digest("c"),
	}
}

func TestReviewUpgradeRollback(t *testing.T) {
	encode := func(c rollbackComparison) []byte {
		t.Helper()
		raw, err := json.Marshal(c.Receipt)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		c.ReceiptSHA256 = hex.EncodeToString(sum[:])
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	check := func(raw []byte, ok bool) {
		t.Helper()
		var out bytes.Buffer
		err := run([]string{"review-upgrade-rollback", "-"}, bytes.NewReader(raw), &out)
		if ok {
			if err != nil || out.String() != "{\"comparison\":\"consistent\",\"installed_acceptance\":\"not_assessed\"}\n" {
				t.Fatal("expected redacted comparison only", err)
			}
		} else if err != errRollbackComparison || out.Len() != 0 {
			t.Fatal("failed to refuse inconsistent evidence", err)
		}
	}
	for _, n := range []int{7, 9} {
		t.Run(upgradegrant.CompletedStages()[n-2], func(t *testing.T) {
			check(encode(rollbackFixture(n)), true)
		})
	}
	for name, mutate := range map[string]func(*rollbackComparison){
		"failed":       func(c *rollbackComparison) { c.Receipt.Outcome = "rollback_failed" },
		"node":         func(c *rollbackComparison) { c.Node = c.Invocation },
		"stale":        func(c *rollbackComparison) { c.Invocation = c.PriorInvocation },
		"same_restart": func(c *rollbackComparison) { c.PriorInvocation = c.Invocation },
		"pending":      func(c *rollbackComparison) { c.MarkerAbsent = false },
		"binding":      func(c *rollbackComparison) { c.Receipt.Binding.PlanSHA256 = c.InventoryBefore },
		"intent":       func(c *rollbackComparison) { c.Receipt.LastStageSHA256 = c.InventoryAfter },
		"stage_time": func(c *rollbackComparison) {
			c.Receipt.Evidence.StageTimes[0] = c.Registration.Intent.Add(-time.Second)
		},
		"old_generation": func(c *rollbackComparison) { c.Receipt.Evidence.FromGenerationSHA256 = c.InventoryBefore },
		"new_generation": func(c *rollbackComparison) { c.Receipt.Evidence.ToGenerationSHA256 = c.InventoryBefore },
		"inode":          func(c *rollbackComparison) { c.Receipt.RestoredCgroupInode++ },
		"inventory":      func(c *rollbackComparison) { c.InventoryBefore = "" },
		"duplicates":     func(c *rollbackComparison) { c.DuplicateCheck = strings.Repeat("0", 64) },
		"registration":   func(c *rollbackComparison) { c.Registration.Sequence++ },
		"late":           func(c *rollbackComparison) { c.Confirmation.AcceptedAt = c.Receipt.VerifiedAt.Add(time.Second) },
		"expired":        func(c *rollbackComparison) { c.Receipt.VerifiedAt = c.Registration.Expires },
		"missing_artifacts": func(c *rollbackComparison) {
			c.Before.Generation.Artifacts = nil
			c.After.Generation.Artifacts = nil
			c.Before.SHA256 = c.Before.Generation.SHA256()
			c.After.SHA256 = c.After.Generation.SHA256()
			c.Registration.SourceGeneration = c.Before.SHA256
			c.Registration.Generation = c.After.SHA256
			c.Confirmation.Registration = c.Registration
			c.Receipt.Evidence.FromGenerationSHA256 = c.Before.SHA256
			c.Receipt.Evidence.ToGenerationSHA256 = c.After.SHA256
		},
		"unchanged_binary": func(c *rollbackComparison) {
			f := &c.Receipt.Evidence.Files[3]
			f.SHA256 = c.Before.Generation.HelperSHA256
			f.Path = "/opt/shapebox-services/releases/" + f.SHA256 + "/node-agent"
		},
		"local_time": func(c *rollbackComparison) {
			c.Confirmation.AcceptedAt = c.Confirmation.AcceptedAt.In(time.FixedZone("other", 3600))
		},
		"drift": func(c *rollbackComparison) {
			c.After.Generation.Kernel += "-changed"
			c.After.SHA256 = c.After.Generation.SHA256()
			c.Registration.Generation = c.After.SHA256
			c.Confirmation.Registration = c.Registration
			c.Receipt.Evidence.ToGenerationSHA256 = c.After.SHA256
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := rollbackFixture(9)
			mutate(&c)
			check(encode(c), false)
		})
	}
	raw := encode(rollbackFixture(7))
	check(bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1), false)
	check(bytes.Replace(raw, []byte(`"receipt_sha256":"`), []byte(`"receipt_sha256":"0`), 1), false)
	check(append(raw, []byte("{}")...), false)
	check(bytes.Repeat([]byte(" "), maxRollbackComparison+1), false)
}
