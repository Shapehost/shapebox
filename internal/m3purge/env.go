package m3purge

// Identity is the host the purge runs on.
type Identity struct {
	Hostname    string `json:"hostname"`
	ProductUUID string `json:"product_uuid"`
	BootID      string `json:"boot_id"`
}

// Env binds the purge to a filesystem root and host adapters. Production is
// Root "/" with root ownership (Production); tests use a temporary root.
type Env struct {
	Root    string
	RootUID uint32
	RootGID uint32
	// Identity reads the host name, SMBIOS product UUID and boot ID.
	Identity func() (Identity, error)
	// FSType returns statfs f_type for a path.
	FSType func(path string) (int64, error)
	// Mounts lists every mount point (real paths).
	Mounts func() ([]string, error)
	// Holders lists processes holding the inode open (fd or mapping).
	Holders func(dev, ino uint64) ([]int, error)
	// Fault simulates interruption at named points in tests; nil in production.
	Fault func(point string) error
}

func (e *Env) fault(point string) error {
	if e.Fault != nil {
		return e.Fault(point)
	}
	return nil
}

// Binding is what the 19 November teardown recorded, as its report
// (docs/reports/m3-lab02-fresh-cycle2-teardown-2026-11-19.md) gives it: the
// reviewed manifest, the install journal and dump hashes, the four anchors,
// and every archived entry's inventory sha256 prefix by archive target. The
// teardown's own receipt and records must agree with all of it.
type Binding struct {
	ManifestSHA256    string
	JournalSHA256     string
	DumpSHA256        string
	Anchors           []string
	InventoryPrefixes map[string]string
}

// Bound is the 19 November teardown (r3, applied 2026-11-19 16:45 UTC).
var Bound = Binding{
	ManifestSHA256: "0950696edfb0a3621300f9af7210de97b642ed2d86a63c41fd8351e697af266c",
	JournalSHA256:  "d4f1487915e5c0f474c02caf5d82f28830e015122821b478cbd940a14f6d4f1a",
	DumpSHA256:     "9dcd9629a9598e89d00d31fae60225a9c985dbbfc9acc118e9f097b106b38caa",
	Anchors:        AnchorsOf(Installation),
	InventoryPrefixes: map[string]string{
		"/etc/.agents-cloud-recovery-m3-20261119/sshd-fragment.conf":                             "4ae0cfbf",
		"/var/lib/.agents-cloud-recovery-m3-20261119/forward-home":                               "a326eebe",
		"/etc/.agents-cloud-recovery-m3-20261119/agents-cloud-control-plane.service.enable-link": "6317da8c",
		"/etc/.agents-cloud-recovery-m3-20261119/agents-cloud-control-plane.service":             "7ddf86c9",
		"/etc/.agents-cloud-recovery-m3-20261119/agents-cloud-node.service":                      "5007465b",
		"/etc/.agents-cloud-recovery-m3-20261119/agents-cloud-helper.service":                    "d97106cd",
		"/etc/.agents-cloud-recovery-m3-20261119/agents-cloud-network.service":                   "57a21500",
		"/etc/.agents-cloud-recovery-m3-20261119/services-configuration":                         "84af9a15",
		"/etc/.agents-cloud-recovery-m3-20261119/input-configuration":                            "3c0b04b4",
		"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration":                    "10347ae1",
		"/opt/.agents-cloud-recovery-m3-20261119/services-release":                               "3725aa2e",
		"/opt/.agents-cloud-recovery-m3-20261119/input-binaries":                                 "a6b0eee0",
		"/opt/.agents-cloud-recovery-m3-20261119/control-plane-binaries":                         "ecccbcb7",
		"/opt/.agents-cloud-recovery-m3-20261119/install-tool":                                   "e0a25488",
		"/var/lib/.agents-cloud-recovery-m3-20261119/server-ca":                                  "43630aee",
		"/var/lib/.agents-cloud-recovery-m3-20261119/node-mount-target":                          "debbe109",
		"/var/lib/agents-cloud/.recovery-m3-20261119/service-agent":                              "b03a9376",
		"/var/lib/agents-cloud/.recovery-m3-20261119/service-install":                            "19a42957",
		"/var/lib/agents-cloud/.recovery-m3-20261119/service-network":                            "cc8a0215",
		"/var/lib/agents-cloud/.recovery-m3-20261119/m3-desktop-runtime":                         "cbf7eeb6",
		"/var/lib/.agents-cloud-recovery-m3-20261119/install-journal":                            "2552a5eb",
	},
}
