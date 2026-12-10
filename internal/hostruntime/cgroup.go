package hostruntime

const DelegatedCgroupRoot = "/sys/fs/cgroup/system.slice/shapebox-helper.service"
const delegatedCgroupRelative = "/system.slice/shapebox-helper.service"
const cgroupParent = DelegatedCgroupRoot + "/smoke"
const persistentCgroup = DelegatedCgroupRoot + "/persistent"
const legacySmokeCgroup = "/sys/fs/cgroup/agents-cloud-helper-smoke"
const legacyPersistentCgroup = "/sys/fs/cgroup/agents-cloud-helper-persistent"

// Empty is allowed only for historical profile/receipt inspection. Actual Linux
// execution and generation observation require the explicit delegated root.
func validCgroupProfile(p Profile) bool {
	return p.CgroupRoot == "" || p.CgroupRoot == DelegatedCgroupRoot
}

// HostLinkAliasPrefix starts the alias of every pool veth host end:
// "shapebox:<claim ID>". The claim checks match on it.
const HostLinkAliasPrefix = "shapebox:"
