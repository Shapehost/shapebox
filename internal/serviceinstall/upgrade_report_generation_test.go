package serviceinstall

import (
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestUpgradeReportGeneration(t *testing.T) {
	for _, name := range []string{
		"exact", "policy_only", "plan_version", "changed_grant", "changed_source", "expired_at_intent", "changed_target",
		"prior_helper", "reused_inode", "missing_cgroup", "cgroup_device", "boot", "workspace", "profile", "preflight",
		"kernel", "envelope_missing", "envelope_capacity", "node_executable", "artifacts_missing",
		"firecracker", "jailer", "guest_kernel", "initrd", "rootfs", "data_disk", "signed_stack_change",
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			other := hash([]byte("other"))
			if name == "policy_only" {
				f.e.Installed.Config.ResourceEnvelope = false
				f.e.Installed = sealFixture(f.e.Installed)
				f.b.FromPlanSHA256 = f.e.Installed.Digest
				f.e.Generation.ResourceEnvelope = nil
				f.b.GenerationSHA256 = f.e.Generation.SHA256()
				f.a.GenerationSHA256 = f.b.GenerationSHA256
			}
			if name == "signed_stack_change" {
				// Even a correctly signed target cannot expand class (ii).
				f.a.Artifacts.Firecracker = other
			}
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
				t.Fatal("invalid fixture authorization")
			}
			plan := upgradeJournalPlan{Version: 1, Binding: f.b, Authorization: auth}
			proof := upgradeHistoricalProof{f.e, f.now}
			var observed hostruntime.HostGeneration
			if !canonicalUpgradeRecord(string(upgradeJSON(t, proof.Generation)), &observed) {
				t.Fatal("invalid fixture generation")
			}
			observed.CgroupInode++
			observed.HelperSHA256 = f.a.Artifacts.Helper
			*observed.Artifacts = f.a.Artifacts
			if observed.ResourceEnvelope != nil {
				observed.ResourceEnvelope.NodeExecutableSHA256 = observed.HelperSHA256
			}
			switch name {
			case "plan_version":
				plan.Version++
			case "changed_grant":
				plan.Authorization.Payload.PolicyID = f.a.ID
				plan.Binding.AuthorizationSHA256 = hash(upgradeJSON(t, plan.Authorization))
			case "changed_source":
				proof.Generation.CPUIdentitySHA256 = other
				observed.CPUIdentitySHA256 = other
			case "expired_at_intent":
				proof.IntentTime = f.a.ExpiresAt
			case "changed_target":
				plan.Binding.TargetAgentSHA256 = other
			case "prior_helper":
				observed.HelperSHA256 = proof.Generation.HelperSHA256
				observed.Artifacts.Helper = observed.HelperSHA256
				observed.ResourceEnvelope.NodeExecutableSHA256 = observed.HelperSHA256
			case "reused_inode":
				observed.CgroupInode = proof.Generation.CgroupInode
			case "missing_cgroup":
				observed.CgroupDevice, observed.CgroupInode = 0, 0
			case "cgroup_device":
				observed.CgroupDevice++
			case "boot":
				observed.BootID = hiBootB
			case "workspace":
				observed.WorkspaceInode++
			case "profile":
				observed.ProfileSHA256 = other
			case "preflight":
				observed.PreflightPolicySHA256 = other
			case "kernel":
				observed.Kernel += ".1"
			case "envelope_missing":
				observed.ResourceEnvelope = nil
			case "envelope_capacity":
				observed.ResourceEnvelope.Fleet.MemoryMiB--
			case "node_executable":
				observed.ResourceEnvelope.NodeExecutableSHA256 = proof.Generation.HelperSHA256
			case "artifacts_missing":
				observed.Artifacts = nil
			case "firecracker":
				observed.Artifacts.Firecracker = other
			case "jailer":
				observed.Artifacts.Jailer = other
			case "guest_kernel":
				observed.Artifacts.Kernel = other
			case "initrd":
				observed.Artifacts.Initrd = other
			case "rootfs":
				observed.Artifacts.RootFS = other
			case "data_disk":
				observed.Artifacts.DataDisk = other
			}
			if name != "node_executable" && name != "artifacts_missing" && !observed.ValidQualificationGeneration() {
				t.Fatal("fixture must exercise comparison with a valid generation")
			}
			before := proof.Generation.SHA256()
			err := compareUpgradeReportGeneration(plan, proof, observed)
			if proof.Generation.SHA256() != before {
				t.Fatal("comparison mutated historical generation")
			}
			if name == "exact" || name == "policy_only" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("expected recovery", err)
			}
		})
	}
}

func TestUpgradeStoppedStackComparison(t *testing.T) {
	for _, direction := range []string{"forward", "restored"} {
		t.Run(direction, func(t *testing.T) {
			restored := direction == "restored"
			f := newUpgradeFixture(t)
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
				t.Fatal("invalid fixture authorization")
			}
			plan := upgradeJournalPlan{Version: 1, Binding: f.b, Authorization: auth}
			proof := upgradeHistoricalProof{f.e, f.now}
			before := proof.Generation.SHA256()
			source := proof.Generation
			source.CgroupInode++
			var target hostruntime.HostGeneration
			if !canonicalUpgradeRecord(string(upgradeJSON(t, source)), &target) {
				t.Fatal("invalid fixture generation")
			}
			target.HelperSHA256 = f.a.Artifacts.Helper
			*target.Artifacts = f.a.Artifacts
			target.ResourceEnvelope.NodeExecutableSHA256 = target.HelperSHA256
			want, opposite := target, source
			if restored {
				want, opposite = source, target
			}
			for _, name := range []string{
				"exact", "direction", "full_digest", "wrong_scope", "wrong_version", "boot", "policy",
				"wrong_device", "zero_inode", "reused_inode", "different_inode", "changed_target",
				"expired_at_intent", "missing_envelope", "changed_envelope", "disabled",
			} {
				t.Run(name, func(t *testing.T) {
					p, h := plan, proof
					dev, ino := want.CgroupDevice, want.CgroupInode
					stack := hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: want.StoppedStackSHA256()}
					switch name {
					case "direction":
						stack.SHA256 = opposite.StoppedStackSHA256()
					case "full_digest":
						stack.SHA256 = want.SHA256()
					case "wrong_scope":
						stack.Scope = "generation_observation"
					case "wrong_version":
						stack.Version++
					case "boot":
						other := want
						other.BootID = hiBootB
						stack.SHA256 = other.StoppedStackSHA256()
					case "policy":
						other := want
						other.PreflightPolicySHA256 = hash([]byte("other"))
						stack.SHA256 = other.StoppedStackSHA256()
					case "wrong_device":
						dev++
					case "zero_inode":
						ino = 0
					case "reused_inode":
						ino = proof.Generation.CgroupInode
						other := want
						other.CgroupInode = ino
						stack.SHA256 = other.StoppedStackSHA256()
					case "different_inode":
						ino++
					case "changed_target":
						p.Binding.TargetAgentSHA256 = hash([]byte("other"))
					case "expired_at_intent":
						h.IntentTime = f.a.ExpiresAt
					case "missing_envelope":
						h.Generation.ResourceEnvelope = nil
					case "changed_envelope":
						env := *h.Generation.ResourceEnvelope
						env.HostTotalBytes++
						h.Generation.ResourceEnvelope = &env
					case "disabled":
						h.Installed.Config.ResourceEnvelope = false
					}
					if stack.SHA256 == "" {
						t.Fatal("invalid fixture projection")
					}
					got, err := compareUpgradeStoppedStack(p, h, restored, dev, ino, stack)
					if proof.Generation.SHA256() != before {
						t.Fatal("comparison mutated historical generation")
					}
					if name == "exact" {
						if err != nil || got != want.SHA256() || got == stack.SHA256 {
							t.Fatal("expected full running generation digest", err)
						}
					} else if err != ErrRecoveryRequired || got != "" {
						t.Fatal("expected recovery without a digest", err)
					}
				})
			}
		})
	}
}
