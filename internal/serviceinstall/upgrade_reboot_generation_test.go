package serviceinstall

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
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

func TestCompareRebootGenerationAtMount(t *testing.T) {
	for _, name := range []string{"fresh_mount", "repeated_mount", "wrong_mount", "missing_mount", "old_policy", "wrong_original_policy", "changed_policy_bytes", "empty_policy", "malformed_policy", "oversized_policy", "changed_host_policy", "changed_artifact", "changed_signature", "same_boot", "unrelated_generation", "unrestricted", "reported_digest"} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			f.e.Installed.Config.ResourceEnvelope = false
			f.e.Installed = sealFixture(f.e.Installed)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
			f.e.Generation.ResourceEnvelope = nil
			f.e.Generation.WorkspaceDevice, f.e.Generation.WorkspaceFilesystemUUID = 7, hiUUIDA
			h := &f.e.Host
			h.Artifacts = slices.Clone(h.Artifacts)
			h.CPUVirtualization, h.KVMAccessible, h.ClockSynchronized, h.Systemd = true, true, true, true
			h.CgroupControllers = []string{"memory", "pids", "cpu"}
			h.OSID, h.OSVersion, h.Kernel, h.Filesystem = "ubuntu", "24.04", f.e.Generation.Kernel, "xfs"
			h.MemoryAvailableBytes, h.DiskAvailableBytes = f.e.Installed.Config.Installer.MinMemoryBytes, f.e.Installed.Config.Installer.MinDiskBytes
			cfg := f.e.Installed.Config.Installer
			cfg.Artifacts = slices.Clone(cfg.Artifacts)
			raw, err := installedPreflight(f.e.Installed, cfg)
			if err != nil || decode(raw, &cfg) != nil {
				t.Fatal("installed preflight fixture", err)
			}
			preflight := string(raw)
			observed := *h
			observed.Artifacts = slices.Clone(h.Artifacts)
			observed.Artifacts[0].Path = installer.SelfNodeAgentPath(f.e.Installed.Agent.SHA256)
			originalPolicy, err := installer.PreflightPolicyDigest(cfg, observed, f.e.Installed.Agent.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			f.e.Generation.PreflightPolicySHA256 = originalPolicy
			if name == "wrong_original_policy" {
				// The signed authority itself is valid; the supplied historical
				// policy still must reconstruct from the original source bytes.
				f.e.Generation.PreflightPolicySHA256 = hash([]byte("wrong original policy"))
			}
			f.b.GenerationSHA256 = f.e.Generation.SHA256()
			f.a.GenerationSHA256 = f.b.GenerationSHA256
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
				t.Fatal("invalid fixture authority")
			}
			proof := upgradeHistoricalProof{f.e, f.now}
			plan := upgradeJournalPlan{Version: 1, Binding: f.b, Authorization: auth}
			if validateUpgradePlanAuthority(plan.Binding, upgradeJSON(t, auth), proof.upgradePlanEvidence, proof.IntentTime) != nil {
				t.Fatal("historical authority fixture refused")
			}
			mount := uint64(123)
			if name == "repeated_mount" {
				mount, err = strconv.ParseUint(proof.Host.MountID, 10, 64)
				if err != nil {
					t.Fatal(err)
				}
			}
			observed.MountID = strconv.FormatUint(mount, 10)
			policy, err := installer.PreflightPolicyDigest(cfg, observed, f.e.Installed.Agent.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			var generation hostruntime.HostGeneration
			if decode(upgradeJSON(t, proof.Generation), &generation) != nil {
				t.Fatal("generation fixture")
			}
			boot, dev, ino := hiBootB, generation.CgroupDevice+1, generation.CgroupInode+1
			generation.BootID, generation.CgroupDevice, generation.CgroupInode = boot, dev, ino
			generation.PreflightPolicySHA256 = policy
			current := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", RestrictedNetwork: true, Generation: generation}
			switch name {
			case "wrong_mount":
				mount++
			case "missing_mount":
				mount = 0
			case "old_policy":
				current.Generation.PreflightPolicySHA256 = originalPolicy
			case "changed_policy_bytes":
				cfg.MinDiskBytes++
				preflight = string(upgradeJSON(t, cfg))
			case "empty_policy":
				preflight = ""
			case "malformed_policy":
				preflight = "{}"
			case "oversized_policy":
				preflight = strings.Repeat(" ", maxJSON+1)
			case "changed_host_policy":
				proof.Host.OSVersion = "24.10"
			case "changed_artifact":
				proof.Host.Artifacts[0].SHA256 = hash([]byte("different artifact"))
			case "changed_signature":
				plan.Authorization.Signature = ""
			case "same_boot":
				boot = proof.Generation.BootID
				current.Generation.BootID = boot
			case "unrelated_generation":
				current.Generation.Kernel += ".1"
			case "unrestricted":
				current.RestrictedNetwork = false
			}
			current.SHA256 = current.Generation.SHA256()
			if name == "reported_digest" {
				current.SHA256 = hash([]byte("different observation"))
			}
			beforeProof, beforePlan, beforeCurrent, beforePreflight := upgradeJSON(t, proof), upgradeJSON(t, plan), upgradeJSON(t, current), preflight
			err = compareRebootGenerationAtMount(proof, plan, current, boot, dev, ino, preflight, mount)
			if !bytes.Equal(beforeProof, upgradeJSON(t, proof)) || !bytes.Equal(beforePlan, upgradeJSON(t, plan)) || !bytes.Equal(beforeCurrent, upgradeJSON(t, current)) || preflight != beforePreflight {
				t.Fatal("comparison mutated inputs")
			}
			if name == "fresh_mount" || name == "repeated_mount" {
				if err != nil {
					t.Fatal(err)
				}
				// The original API still requires the original policy exactly.
				if defaultErr := compareRebootGeneration(proof, plan, current, boot, dev, ino); (defaultErr == nil) != (name == "repeated_mount") {
					t.Fatal("default comparison semantics changed", defaultErr)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("expected recovery", err)
			}
		})
	}
}
