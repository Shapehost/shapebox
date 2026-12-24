package serviceinstall

import "strings"

// KVM_CREATE_DEVICE uses the driver's name for its anonymous inode.
// Keep the original VM and vCPU checks and recognize driver-specific
// names without rejecting every ordinary path containing "kvm-".
func upgradeKVMTarget(target string) bool {
	return strings.Contains(target, "kvm-vm") || strings.Contains(target, "kvm-vcpu") ||
		strings.Contains(target, "anon_inode:kvm-") || strings.Contains(target, "anon_inode:[kvm-")
}
