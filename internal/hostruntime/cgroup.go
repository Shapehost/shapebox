package hostruntime

const DelegatedCgroupRoot = "/sys/fs/cgroup/system.slice/agents-cloud-helper.service"
const delegatedCgroupRelative = "/system.slice/agents-cloud-helper.service"
const cgroupParent = DelegatedCgroupRoot + "/smoke"
const persistentCgroup = DelegatedCgroupRoot + "/persistent"
const legacySmokeCgroup = "/sys/fs/cgroup/agents-cloud-helper-smoke"
const legacyPersistentCgroup = "/sys/fs/cgroup/agents-cloud-helper-persistent"

// Empty is allowed only for historical profile/receipt inspection. Actual Linux
// execution and generation observation require the explicit delegated root.
func validCgroupProfile(p Profile) bool {
	return p.CgroupRoot == "" || p.CgroupRoot == DelegatedCgroupRoot
}
