package serviceinstall

import "testing"

func TestUpgradeKVMTarget(t *testing.T) {
	for _, target := range []string{
		"anon_inode:kvm-vm", "anon_inode:kvm-vcpu:0", "anon_inode:kvm-vm-stats",
		"anon_inode:kvm-vfio", "anon_inode:[kvm-arm-vgic-v2]", "anon_inode:kvm-arm-vgic-v3",
		"anon_inode:kvm-arm-vgic-its", "anon_inode:[kvm-device]",
	} {
		if !upgradeKVMTarget(target) {
			t.Errorf("missed %q", target)
		}
	}
	for _, target := range []string{"anon_inode:[eventpoll]", "anon_inode:[eventfd]", "/var/log/kvm-helper.log"} {
		if upgradeKVMTarget(target) {
			t.Errorf("unexpected refusal of %q", target)
		}
	}
}
