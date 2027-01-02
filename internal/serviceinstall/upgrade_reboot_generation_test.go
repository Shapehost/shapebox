package serviceinstall

import (
	"bytes"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestCompareRebootGeneration(t *testing.T) {
	for _, name := range []string{
		"exact", "repeated_cgroup", "original_resource_envelope", "plan_version", "changed_signature",
		"changed_authority", "changed_original_generation", "changed_binding_generation", "expired_at_intent",
		"missing_intent", "consumed_authority", "changed_target", "original_forwarding", "source_envelope_flag",
		"same_boot", "missing_boot", "invalid_boot", "other_boot", "missing_device", "missing_inode",
		"other_device", "other_inode", "observation_version", "observation_scope", "ready", "unrestricted",
		"observation_digest", "invalid_profiles", "generation_version", "machine", "architecture", "kernel", "cpu",
		"candidate_helper", "workspace_device", "workspace_inode", "workspace_uuid", "filesystem", "profile", "preflight",
		"runtime_profile", "current_resource_envelope", "missing_artifacts", "firecracker", "jailer", "guest_kernel", "initrd", "rootfs", "data_disk",
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			envelope := f.e.Generation.ResourceEnvelope
			if name != "original_resource_envelope" {
				f.e.Installed.Config.ResourceEnvelope = false
				f.e.Generation.ResourceEnvelope = nil
			}
			if name == "original_forwarding" {
				f.e.Installed.Config.ManagedIPv4Forwarding = true
				f.e.Installed.Forwarding = &ForwardingPlan{Before: forwardingFixture(), Unit: networkUnit(f.e.Installed)}
			}
			f.e.Installed = sealFixture(f.e.Installed)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
			f.e.Generation.WorkspaceDevice = 7
			f.e.Generation.WorkspaceFilesystemUUID = hiUUIDA
			f.b.GenerationSHA256 = f.e.Generation.SHA256()
			f.a.GenerationSHA256 = f.b.GenerationSHA256
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
				t.Fatal("invalid fixture authorization")
			}
			plan := upgradeJournalPlan{Version: 1, Binding: f.b, Authorization: auth}
			proof := upgradeHistoricalProof{f.e, f.now}
			if err := validateUpgradePlanAuthority(plan.Binding, upgradeJSON(t, auth), proof.upgradePlanEvidence, proof.IntentTime); err != nil {
				t.Fatal("fixture must have valid historical authority", err)
			}
			var generation hostruntime.HostGeneration
			if !canonicalUpgradeRecord(string(upgradeJSON(t, proof.Generation)), &generation) {
				t.Fatal("invalid fixture generation")
			}
			boot, dev, ino := hiBootB, generation.CgroupDevice+1, generation.CgroupInode+1
			generation.BootID, generation.CgroupDevice, generation.CgroupInode = boot, dev, ino
			current := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", RestrictedNetwork: true, Generation: generation, SHA256: generation.SHA256()}
			if !current.Valid() || !current.Generation.ValidQualificationGeneration() {
				t.Fatal("fixture must have a valid current observation")
			}
			other := hash([]byte("other"))
			switch name {
			case "repeated_cgroup":
				dev, ino = proof.Generation.CgroupDevice, proof.Generation.CgroupInode
				current.Generation.CgroupDevice, current.Generation.CgroupInode = dev, ino
			case "plan_version":
				plan.Version++
			case "changed_signature":
				plan.Authorization.Signature = ""
				plan.Binding.AuthorizationSHA256 = hash(upgradeJSON(t, plan.Authorization))
			case "changed_authority":
				plan.Authorization.Payload.PolicyID = f.a.ID
				plan.Binding.AuthorizationSHA256 = hash(upgradeJSON(t, plan.Authorization))
			case "changed_original_generation":
				proof.Generation.CPUIdentitySHA256 = other
				current.Generation.CPUIdentitySHA256 = other
			case "changed_binding_generation":
				plan.Binding.GenerationSHA256 = other
			case "expired_at_intent":
				proof.IntentTime = plan.Authorization.Payload.ExpiresAt
			case "missing_intent":
				proof.IntentTime = time.Time{}
			case "consumed_authority":
				proof.Consumed[plan.Binding.AuthorizationSHA256] = plan.Authorization.Payload.ID
			case "changed_target":
				plan.Binding.TargetAgentSHA256 = other
			case "source_envelope_flag":
				proof.Installed.Config.ResourceEnvelope = true
			case "same_boot":
				boot = proof.Generation.BootID
				current.Generation.BootID = boot
			case "missing_boot":
				boot = ""
			case "invalid_boot":
				boot = "not-a-boot-id"
			case "other_boot":
				current.Generation.BootID = "33333333-3333-3333-3333-333333333333"
			case "missing_device":
				dev = 0
			case "missing_inode":
				ino = 0
			case "other_device":
				dev++
			case "other_inode":
				ino++
			case "observation_version":
				current.Version++
			case "observation_scope":
				current.Scope = "stopped_stack_observation"
			case "ready":
				current.Ready = true
			case "unrestricted":
				current.RestrictedNetwork = false
			case "invalid_profiles":
				current.RuntimeProfiles = []string{other, other}
			case "generation_version":
				current.Generation.Version++
			case "machine":
				current.Generation.MachineIDHash = other
			case "architecture":
				current.Generation.Architecture = "arm64"
				current.Generation.Artifacts.Architecture = "arm64"
			case "kernel":
				current.Generation.Kernel += ".1"
			case "cpu":
				current.Generation.CPUIdentitySHA256 = other
			case "candidate_helper":
				current.Generation.HelperSHA256 = plan.Binding.TargetAgentSHA256
				current.Generation.Artifacts.Helper = plan.Binding.TargetAgentSHA256
			case "workspace_device":
				current.Generation.WorkspaceDevice++
			case "workspace_inode":
				current.Generation.WorkspaceInode++
			case "workspace_uuid":
				current.Generation.WorkspaceFilesystemUUID = hiUUIDB
			case "filesystem":
				current.Generation.FilesystemType++
			case "profile":
				current.Generation.ProfileSHA256 = other
			case "preflight":
				current.Generation.PreflightPolicySHA256 = other
			case "runtime_profile":
				current.Generation.RuntimeProfileSHA256 = other
			case "current_resource_envelope":
				current.Generation.ResourceEnvelope = envelope
			case "missing_artifacts":
				current.Generation.Artifacts = nil
			case "firecracker":
				current.Generation.Artifacts.Firecracker = other
			case "jailer":
				current.Generation.Artifacts.Jailer = other
			case "guest_kernel":
				current.Generation.Artifacts.Kernel = other
			case "initrd":
				current.Generation.Artifacts.Initrd = other
			case "rootfs":
				current.Generation.Artifacts.RootFS = other
			case "data_disk":
				current.Generation.Artifacts.DataDisk = other
			}
			current.SHA256 = current.Generation.SHA256()
			if name == "observation_digest" {
				current.SHA256 = other
			}
			beforeProof, beforePlan, beforeCurrent := upgradeJSON(t, proof), upgradeJSON(t, plan), upgradeJSON(t, current)
			err := compareRebootGeneration(proof, plan, current, boot, dev, ino)
			if !bytes.Equal(beforeProof, upgradeJSON(t, proof)) || !bytes.Equal(beforePlan, upgradeJSON(t, plan)) || !bytes.Equal(beforeCurrent, upgradeJSON(t, current)) {
				t.Fatal("comparison mutated its inputs")
			}
			if name == "exact" || name == "repeated_cgroup" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("expected recovery", err)
			}
		})
	}
}
