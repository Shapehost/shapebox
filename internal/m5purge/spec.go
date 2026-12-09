// Package m5purge is the allowlisted purge of the secret files that an M5
// teardown (internal/m3teardown revision r4, cmd/lab-m5-teardown) archived on
// lab02 (M5-H9 = archive then purge). It is the M5 counterpart of
// internal/m3purge (H3′): one binary binds each completed r4 teardown by its
// reviewed records (Teardown), and the code that reads them is the same for
// the abandon teardowns (M-A, 22 November; M-B, 23 November; M-C, 30
// November; M-D, 1 December) and the success-path teardown (W6).
//
// Nothing is derived from the live archive alone. The removal set is computed
// from the teardown's own records (the receipt, the manifest it names, the
// settled lab-filesystem inventory and the lab archive record), filtered
// through a static, reviewed table of secret files (Secrets). The live
// archive must then equal those records exactly before plan writes anything
// and again before apply removes anything:
//
//   - the renamed trees (units, configuration, binaries, CA, install journal,
//     work stages) inode for inode and byte for byte, as r4 recorded them in
//     its manifest;
//   - the lab filesystem copy (<data anchor>/lab-fs, r4 step 09a) path for
//     path by kind, owner, mode, size and sha256 against the settled lab
//     inventory (06-paths-settled) less the images r4 verified in place and
//     never copied, with its normalized digest equal to the receipt's; its
//     inodes are new (a copy), so plan records them and apply requires them.
//
// Every other archived file, the anchors' owner records, the whole teardown
// state (manifest, step journal, database dump, receipt) and every other
// recovery anchor on lab02 (earlier M3 and M5 teardowns) are kept and
// verified unchanged.
//
// Removal is unlink(2) of the one name of a single-link file: see
// docs/runbooks/m5-lab02-installed-transition.md, "M5-H9: purge of the
// archived secrets", for what that does and does not remove.
package m5purge

import (
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

const (
	Version = 1

	planName     = "plan.json"
	receiptName  = "receipt.json"
	lockName     = "lock"
	stepsDirName = "steps"

	// The teardown's state directory (m3teardown.StateDir) and file names
	// (internal/m3teardown spec.go, apply.go, m5_apply.go).
	teardownManifest    = "manifest.json"
	teardownReceipt     = "complete.json"
	teardownLock        = "lock"
	teardownDump        = "database.dump"
	teardownSettledStep = "steps/06-paths-settled.done.json"
	teardownLabStep     = "steps/09a-lab-fs-archive.done.json"
	teardownStepSettled = "06-paths-settled"
	teardownStepLab     = "09a-lab-fs-archive"
	teardownAnchorOwner = "owner.json"
	teardownVersion     = 2
	teardownScope       = "archive the persistent M5 lab02 installation; dump its database; keep the object store, PostgreSQL, release and candidate inputs"
	teardownSecretPurge = "not an r4 input (M5-H9): r4 purges nothing; the archived secrets stay in the anchors until the separate reviewed purge after M.6"
	// labFS is the lab filesystem copy below the data anchor (r4 labFSDir).
	labFS        = "lab-fs"
	labFSPartial = "lab-fs.partial"

	maxTeardownRecord = 64 << 20
	maxPurgeRecord    = 64 << 20
	maxInventory      = 32768
	// maxRetainedInventory bounds the stat-only walk of one retained anchor.
	maxRetainedInventory = 262144
	maxFileBytes         = 2 << 30

	independentObservation = "required: this receipt is the executor's own record, not an independent observation"
)

// Filesystem types whose unlink semantics the runbook documents (statfs
// f_type). Anything else is refused.
const (
	FSExt4 int64 = 0xEF53
	FSXFS  int64 = 0x58465342
)

// AnchorParents are the four directories r4 creates anchors in, with the
// name prefix each anchor carries (m3teardown.Use). Every other entry with
// that prefix is another teardown's anchor: retained, never opened for
// writing, verified unchanged.
var AnchorParents = []struct{ Dir, Prefix string }{
	{"/etc", ".agents-cloud-recovery-"},
	{"/opt", ".agents-cloud-recovery-"},
	{"/var/lib", ".agents-cloud-recovery-"},
	{m3teardown.DataRoot, ".recovery-"},
}

// AnchorsOf is the four anchors of an installation's teardown, in r4's order.
func AnchorsOf(name string) []string {
	out := make([]string, 0, len(AnchorParents))
	for _, p := range AnchorParents {
		out = append(out, p.Dir+"/"+p.Prefix+name)
	}
	return out
}

// StageOf is the purge's stage directory for an installation's archive; its
// state directory holds the lock, plan, step journal and receipt.
func StageOf(name string) string { return m3teardown.LabRoot + "/m5-purge-" + name }

func under(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

// LabArchive is the binding of r4's lab filesystem copy (receipt
// m5.lab_fs_archive): the normalized inventory digest and its counts.
type LabArchive struct {
	SHA256 string
	Files  int
	Dirs   int
	Bytes  int64
}

// Teardown is one completed r4 teardown the purge may act on: r4's own
// binding of the installation (Install, the code-defined layout and
// allowlist) and the values its report and receipt give. Every value must be
// equal in the teardown's records on lab02, or plan refuses.
type Teardown struct {
	// Name is the operator's --teardown value.
	Name string
	// Report is where the values come from.
	Report string
	// Install is r4's binding (m3teardown.Use); nil while pending.
	Install *m3teardown.Installation
	// Abandon is the r4 abandon shape's name ("" for the success path).
	Abandon string
	// The teardown state's records: manifest.json and complete.json (the
	// receipt's bytes are the JSON line r4's apply printed), and what the
	// receipt binds.
	ManifestSHA256 string
	ReceiptSHA256  string
	JournalSHA256  string
	DumpSHA256     string
	LabArchive     LabArchive
	// Archived is every present archive target's inventory sha256.
	Archived map[string]string
	// Exact is what the teardown's records must derive beyond their hashes
	// (M-B onward; nil for M-A, bound before these rows existed and purged).
	Exact *Exact
	// Loss binds the accept-loss shape of an r4 w3pp-e4-cold teardown (M-C):
	// nil for every teardown that archived its lab filesystem. Set, the
	// binding has no LabArchive and accepts only that receipt shape.
	Loss *Loss
	// Pending names the values a later window still has to give; plan and
	// apply refuse while it is not empty.
	Pending []string
}

// Exact binds, value by value, what plan and apply derive from a teardown's
// records: r4's lab archive exceptions as the receipt lists them, the
// removal set and the kept secret-like names. The hashes above already fix
// the records; these rows make the reviewed outcome itself part of the
// binary, so that a file the review did not see (an unexpected secret, an
// optional class present, a secret-like name in a stage) refuses instead of
// being removed or kept silently.
type Exact struct {
	// VerifiedInPlace is the receipt's m5.lab_fs_archive verified_not_copied
	// (lab-fs relative path -> sha256), exactly.
	VerifiedInPlace map[string]string
	// SpecialFiles is its special_files_not_copied, exactly and in order.
	SpecialFiles []m3teardown.SpecialFile
	// Removals is the derived removal set (absolute path -> class), exactly.
	Removals map[string]string
	// KeptSecretLike is the derived kept_secret_like_names, exactly (sorted;
	// empty means none).
	KeptSecretLike []string
	// RequiredLabFiles are lab-fs relative paths that must be regular files
	// in the settled record (less the paths verified in place) and present
	// in the live lab copy, as settled, before any removal: plan lists each
	// as a required line and refuses if one is absent or differs, and apply
	// re-checks them before its first removal and after its last. Sorted;
	// nil for every binding but M-D (m-d: two lab files the M-D.7 observer
	// did not list, coordinator decision of 2026-12-01). Never a removal and
	// never a path verified in place.
	RequiredLabFiles []string
}

// Loss is the accept-loss receipt shape (runbook "M-C post-reset route",
// "The accept-loss route of w3pp-e4-cold"): r4 never attached, mounted or
// archived the lab image and removed it unattached, under the recorded loss
// decision. The receipt records m5.lab_fs_unmounted and m5.loop_detached
// false, m5.image_removed true, m5.lab_fs_archive.not_archived (the image,
// the manifest's statement and the decision digest, nothing copied), and
// its post-reboot form: the accepted boot, the helper close, where r4
// re-created /run/sshd and the unrelated services it recorded as started. Step 06 settled no lab tree and the data anchor
// holds no lab-fs. Plan and apply require exactly these values.
type Loss struct {
	// Image is the lab image whose contents are not archived.
	Image string
	// DecisionSHA256 is the recorded loss decision's digest
	// (LOSS_DECISION_SHA, m5.cold.accept_loss.loss_decision_sha256).
	DecisionSHA256 string
	// BootID is the coordinator-accepted boot the teardown ran on.
	BootID string
	// HelperClose is m5.helper_close.
	HelperClose string
	// RunSSHDRecreated is m5.run_sshd_recreated, in order (bound even when
	// empty: nil is an unfilled binding).
	RunSSHDRecreated []string
	// RunningServicesAdded is the receipt's unrelated_running_services_added
	// (recorded by r4, not part of the installation), exactly.
	RunningServicesAdded []string
}

// MA is the M-A abandon teardown of the W3c-stuck installation (r4
// ac5440b3, applied 2026-11-22 10:44-10:46Z;
// docs/reports/m5-lab02-ma2-2026-11-22.md). The receipt values are the
// receipt line M-A.6 printed (evidence m5-lab02-ma2-20261122/apply/output.txt,
// line 3; its sha256 with the trailing newline is ReceiptSHA256).
var MA = &Teardown{
	Name:           "m-a",
	Report:         "docs/reports/m5-lab02-ma2-2026-11-22.md",
	Install:        m3teardown.InstallM5W3cAbandon,
	Abandon:        "w3c-f4",
	ManifestSHA256: "5f12c26f93f05c932301bbd7f96e4459fee637c4df14c338ac2ae592fef4e6ec",
	ReceiptSHA256:  "daf16f1fc797364b90bb222ecab7c455bfc94f0cb133d3cf598b7152fa8ae066",
	JournalSHA256:  "bc7cae92c06460fd13f0dddedc7227f972794414c1a0e8b3a07c2a140a2c7a1e",
	DumpSHA256:     "e2b3a39de255f359da8a130cb7779ffa29f3bbf95f5c96bd1bb83b31ea4279ff",
	LabArchive:     LabArchive{SHA256: "61136b71e6543f23e729b85c31a98bc3b4d9a5c21cd0b3b6c3dd1321cc44017a", Files: 844, Dirs: 51, Bytes: 61589896},
	Archived: map[string]string{
		"/etc/.agents-cloud-recovery-m5-20261120/sshd-fragment.conf":                             "bd8f5397dd83215aded1b27117163acffc46df72d198a62f57e686bbe4410f2f",
		"/var/lib/.agents-cloud-recovery-m5-20261120/forward-home":                               "474b52e5a41878c4382c6550eb1d988fd59ce0ea0e6bf1ed1421481de23307e4",
		"/etc/.agents-cloud-recovery-m5-20261120/agents-cloud-control-plane.service.enable-link": "f0ee336cc4cbc15013da97add557436489d2a3878478d5f0dec46bd0629f70d3",
		"/etc/.agents-cloud-recovery-m5-20261120/agents-cloud-control-plane.service":             "9f581034e68a5ae844a37d13bc9bb7147db4729fbda4e1a6a99f33e14e8fc387",
		"/etc/.agents-cloud-recovery-m5-20261120/agents-cloud-node.service":                      "ea350f475791fdfd50e54bd73a529064afc5d6055e35e328632adad305e7b9aa",
		"/etc/.agents-cloud-recovery-m5-20261120/agents-cloud-helper.service":                    "ce882c63d00071c3a1f41a2772e35e274534305b599b9e462272b8a41d795743",
		"/etc/.agents-cloud-recovery-m5-20261120/agents-cloud-network.service":                   "024a1505812136980f735cb60e2d3183f8c4e2c5ed5f0d2cd8bce1df2c391e94",
		"/etc/.agents-cloud-recovery-m5-20261120/services-configuration":                         "9d4d6a5bb93cdcdd903b5f8e15c631faad47b9a64f5e9a360c57915ca148178d",
		"/etc/.agents-cloud-recovery-m5-20261120/input-configuration":                            "5f5c8a39834d3bad4b1248beaee66c8452266c23b87c91859b86e41618720bb8",
		"/etc/.agents-cloud-recovery-m5-20261120/control-plane-configuration":                    "e12528e89f162d6543d27f69fa9fed86013c2749d18e944b1d104f617d3b4f92",
		"/opt/.agents-cloud-recovery-m5-20261120/services-release":                               "f8aaa1cf07e44b93ea5f54897a78d7cfac5500dd8b539d267942fa7262cd0c58",
		"/opt/.agents-cloud-recovery-m5-20261120/input-binaries":                                 "e4a209866906269a4c240a8f2e77fa7e131b58ddf1ae69777eca7b5de63bac06",
		"/opt/.agents-cloud-recovery-m5-20261120/control-plane-binaries":                         "0efa9b58b6fd71517bcbbb01f03f7330ebfa955b3ac0556e527aea6f6c364faf",
		"/opt/.agents-cloud-recovery-m5-20261120/install-tool":                                   "25caf214d303c01ade6dc67381742430d8b608b529c001c4b34c5d61607bf695",
		"/opt/.agents-cloud-recovery-m5-20261120/delivery-stage":                                 "4a6b24a554d44688f74174883fb282fcb341480e15b262dae1d8a14f2ea5c552",
		"/opt/.agents-cloud-recovery-m5-20261120/g4-fault":                                       "459164a2f13fb13ffbd1a3cc3cb022fe3188666620320778c44cf5b767d86065",
		"/var/lib/.agents-cloud-recovery-m5-20261120/server-ca":                                  "4b30989f745a44a5a4647f3bfd79f6ef18075623a4b09510b6962ca5dc66b0a8",
		"/var/lib/.agents-cloud-recovery-m5-20261120/node-mount-target":                          "91465bc43f20e46285339b4aa62eb31b37c737f421838d4f758b15d8b6bc8181",
		"/var/lib/.agents-cloud-recovery-m5-20261120/install-journal":                            "a7efe1a790ecefdb31b57341804be7a61753e3fd30f82e35557f09141f061bbd",
	},
}

// MB is the M-B abandon teardown of the W5-stuck W2′ installation (r4
// 7b36a639, the dead node form of #607, applied 2026-11-23 20:57:19-20:58:13Z;
// docs/reports/m5-lab02-mb3-2026-11-23.md). Every value was copied by script
// from the M-B attempt-3 evidence (m5-lab02-mb3-20261123): the receipt line
// apply/output.txt line 3 (its sha256 with the trailing newline is
// ReceiptSHA256), and for Exact its m5.lab_fs_archive and the plan's lab
// inventory (plan/output.txt line 55: identity.json is the only lab secret;
// no certificate recovery, no interrupted identity write, no secret-like
// name). The 20 archive targets are r4's allowlist for InstallM5W5Abandon:
// M-A's 19 plus the handoff stage, which holds no secret (the handoff tool,
// its config of path and sha256 pins, the target units and preflight.json,
// and the run's receipt, backups and output); the delivery stage holds the
// wrapper, the two selector inputs and the four runs' receipts, units and
// output (IDs and hashes only).
var MB = &Teardown{
	Name:           "m-b",
	Report:         "docs/reports/m5-lab02-mb3-2026-11-23.md",
	Install:        m3teardown.InstallM5W5Abandon,
	Abandon:        "w5-i2",
	ManifestSHA256: "1c0565c64fce208c82e91f62d5e694fc80f370e4accff72c40083bd604302509",
	ReceiptSHA256:  "c510f2919b9093b99abb82f1719450fb0c24ce346cb86281d222f7bf91103ba8",
	JournalSHA256:  "13529c17ff155da75e9899393c57c611ab845cfa912f009efde604b11312bff8",
	DumpSHA256:     "dbadec56ed4be0eebdebc427405ae811eaf778bbe4e0e5fe8a1ef95c0c5941db",
	LabArchive:     LabArchive{SHA256: "97a415ff685ac74c70973e1321173744d7e4f1b24287274db9c7a22dff9b58db", Files: 561, Dirs: 41, Bytes: 60389553},
	Archived: map[string]string{
		"/etc/.agents-cloud-recovery-m5-20261122/sshd-fragment.conf":                             "f21b18f3ab694023c097f7cf8d66f41f7586d92b7fca04395389596316ccac4e",
		"/var/lib/.agents-cloud-recovery-m5-20261122/forward-home":                               "faed9d8373004551856ea329382769c93c93ee48f33d69a1e25284653b239f14",
		"/etc/.agents-cloud-recovery-m5-20261122/agents-cloud-control-plane.service.enable-link": "09a9e37fe5dcb6607fcc6f04a3ac1c6a92812b2718704e7c03af2aa4c64abdf6",
		"/etc/.agents-cloud-recovery-m5-20261122/agents-cloud-control-plane.service":             "c2baeb2ea43987707b877e44e3870f5be6c3a12ae29bbd7bfcc5ab7cf3667367",
		"/etc/.agents-cloud-recovery-m5-20261122/agents-cloud-node.service":                      "b136356761f09f03bba529c086b437b7298b611d7b6a6302257c18bb5ef555b3",
		"/etc/.agents-cloud-recovery-m5-20261122/agents-cloud-helper.service":                    "70b4b568ba227381b8426b8b774bf9347e39b70213b035889f5104f39d29fcde",
		"/etc/.agents-cloud-recovery-m5-20261122/agents-cloud-network.service":                   "07b8e9e63056fa5dbc049594dd6f628f695039d1cfc6329b399836895a613663",
		"/etc/.agents-cloud-recovery-m5-20261122/services-configuration":                         "0c5e3cbea9e95f21c9884ffe975a644f23983c8866fe87c02b991fe61d286e5b",
		"/etc/.agents-cloud-recovery-m5-20261122/input-configuration":                            "bb94d3cc73068ee7871d966156d56149dbf152de7f8270d9c1bd8deab83275c5",
		"/etc/.agents-cloud-recovery-m5-20261122/control-plane-configuration":                    "18c97cb7a9524fd2eb0e90d4d5b59dc4126b01269b75b3b638d3c7769ea942ee",
		"/opt/.agents-cloud-recovery-m5-20261122/services-release":                               "fca2b42e1ce43250d4ce1ad006ded67ead87648fc1c04f9de9527cf61fc7f71c",
		"/opt/.agents-cloud-recovery-m5-20261122/input-binaries":                                 "c5aebe2fc2c37d6a87ecd4737a36ed2ac08bb564d6073590349a21d895f7659d",
		"/opt/.agents-cloud-recovery-m5-20261122/control-plane-binaries":                         "39ad216c35c5b5c36d7d5c8e35cd0f39b8ff49148a53a7d7af0f5e32df0f8899",
		"/opt/.agents-cloud-recovery-m5-20261122/install-tool":                                   "9f6834a802474e254272d2d6c38e4247e506465b7ae8a39ce427d109640946b3",
		"/opt/.agents-cloud-recovery-m5-20261122/delivery-stage":                                 "db86781f34fc0f213ab1e59934daf3c3231172565911006c3a4e0207cd35c7ac",
		"/opt/.agents-cloud-recovery-m5-20261122/handoff-stage":                                  "017a41d3fd94f2542910b0483f7d6fb89ccef72fdbe40777b7fca909597e4cc0",
		"/opt/.agents-cloud-recovery-m5-20261122/g4-fault":                                       "82591f4bffa0307b05aaeb1811d7126126bec9353ad232171b073c8b7e1d4a3c",
		"/var/lib/.agents-cloud-recovery-m5-20261122/server-ca":                                  "b91611fe7334599a2ebee91a8e8d359996d483f9a72acb855ae4bf6cd198a8ff",
		"/var/lib/.agents-cloud-recovery-m5-20261122/node-mount-target":                          "d4e2802f06b7e64cf8b11bde9f13a30c088cc50bebb1bfea41db484e8a6a4237",
		"/var/lib/.agents-cloud-recovery-m5-20261122/install-journal":                            "9ba33c121093e07bc628cb304d59ba7efa4ea321d7c4ce55597439822a3b5e3e",
	},
	Exact: &Exact{
		VerifiedInPlace: map[string]string{
			"abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/checkpoint-artifacts/c7fdb7962ba19753bab256c40b70fb46/data.ext4":                                                     "5105f5ff542c0e735bc718b5aabe2f503a7e1f954e5d77e4c88ee01c4ceff09b",
			"abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/checkpoint-artifacts/c7fdb7962ba19753bab256c40b70fb46/memory.bin":                                                    "255b70b0ab48a84c2e540af6cdf1f7045fa871c4b6bcf5eca7c6bdf402829321",
			"abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/checkpoint-artifacts/c7fdb7962ba19753bab256c40b70fb46/root.ext4":                                                     "5d967a95315ed99d3732a5c07633361a4c8c0cddbc1fe7cbffbd4c01487e1e1a",
			"abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/checkpoint-captures/c7fdb7962ba19753bab256c40b70fb46/data.ext4":                                                      "5105f5ff542c0e735bc718b5aabe2f503a7e1f954e5d77e4c88ee01c4ceff09b",
			"abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/checkpoint-captures/c7fdb7962ba19753bab256c40b70fb46/memory.bin":                                                     "255b70b0ab48a84c2e540af6cdf1f7045fa871c4b6bcf5eca7c6bdf402829321",
			"abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/checkpoint-captures/c7fdb7962ba19753bab256c40b70fb46/root.ext4":                                                      "5d967a95315ed99d3732a5c07633361a4c8c0cddbc1fe7cbffbd4c01487e1e1a",
			"abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/persistent-disks/ccd2c3b795065d4e6451f4b39a2eea8e/jails/firecracker/ccd2c3b795065d4e6451f4b39a2eea8e/root/data.ext4": "5105f5ff542c0e735bc718b5aabe2f503a7e1f954e5d77e4c88ee01c4ceff09b",
			"abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/persistent-disks/ccd2c3b795065d4e6451f4b39a2eea8e/jails/firecracker/ccd2c3b795065d4e6451f4b39a2eea8e/root/root.ext4": "5d967a95315ed99d3732a5c07633361a4c8c0cddbc1fe7cbffbd4c01487e1e1a",
			"linux-images/candidate-aXSTmFd4/data.ext4": "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
			"linux-images/candidate-aXSTmFd4/root.ext4": "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		},
		SpecialFiles: []m3teardown.SpecialFile{
			{Path: "abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/persistent-disks/ccd2c3b795065d4e6451f4b39a2eea8e/jails/firecracker/ccd2c3b795065d4e6451f4b39a2eea8e/root/api.socket", Kind: "unix_socket", Device: 1793, Inode: 100663443, UID: 200000, GID: 200000, Mode: 0o700, Links: 1, Size: 0, Major: 0, Minor: 0},
			{Path: "abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/persistent-disks/ccd2c3b795065d4e6451f4b39a2eea8e/jails/firecracker/ccd2c3b795065d4e6451f4b39a2eea8e/root/dev/kvm", Kind: "char_device", Device: 1793, Inode: 67240078, UID: 200000, GID: 200000, Mode: 0o600, Links: 1, Size: 0, Major: 10, Minor: 232},
			{Path: "abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/persistent-disks/ccd2c3b795065d4e6451f4b39a2eea8e/jails/firecracker/ccd2c3b795065d4e6451f4b39a2eea8e/root/dev/net/tun", Kind: "char_device", Device: 1793, Inode: 100663441, UID: 200000, GID: 200000, Mode: 0o600, Links: 1, Size: 0, Major: 10, Minor: 200},
			{Path: "abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/persistent-disks/ccd2c3b795065d4e6451f4b39a2eea8e/jails/firecracker/ccd2c3b795065d4e6451f4b39a2eea8e/root/dev/urandom", Kind: "char_device", Device: 1793, Inode: 67240079, UID: 200000, GID: 200000, Mode: 0o600, Links: 1, Size: 0, Major: 1, Minor: 9},
			{Path: "abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/persistent-disks/ccd2c3b795065d4e6451f4b39a2eea8e/jails/firecracker/ccd2c3b795065d4e6451f4b39a2eea8e/root/dev/userfaultfd", Kind: "char_device", Device: 1793, Inode: 67240080, UID: 200000, GID: 200000, Mode: 0o600, Links: 1, Size: 0, Major: 10, Minor: 257},
			{Path: "abandoned-w5-i2/fleet/ccd2c3b795065d4e6451f4b39a2eea8e/persistent-disks/ccd2c3b795065d4e6451f4b39a2eea8e/jails/firecracker/ccd2c3b795065d4e6451f4b39a2eea8e/root/vsock.sock", Kind: "unix_socket", Device: 1793, Inode: 100663444, UID: 200000, GID: 200000, Mode: 0o700, Links: 1, Size: 0, Major: 0, Minor: 0},
		},
		Removals: map[string]string{
			"/etc/.agents-cloud-recovery-m5-20261122/services-configuration/ticket":                          "enrollment-ticket",
			"/etc/.agents-cloud-recovery-m5-20261122/input-configuration/ticket":                             "enrollment-ticket",
			"/etc/.agents-cloud-recovery-m5-20261122/control-plane-configuration/private/bootstrap.token":    "bootstrap-token",
			"/etc/.agents-cloud-recovery-m5-20261122/control-plane-configuration/private/database-url":       "database-url",
			"/etc/.agents-cloud-recovery-m5-20261122/control-plane-configuration/private/execution.key":      "execution-signing-key",
			"/etc/.agents-cloud-recovery-m5-20261122/control-plane-configuration/private/node-ca/ca-key.pem": "node-issuer-key",
			"/etc/.agents-cloud-recovery-m5-20261122/control-plane-configuration/private/server-key.pem":     "server-tls-key",
			"/var/lib/.agents-cloud-recovery-m5-20261122/server-ca/ca-key.pem":                               "server-ca-key",
			"/var/lib/agents-cloud/.recovery-m5-20261122/lab-fs/service-agent/identity.json":                 "node-identity",
		},
		KeptSecretLike: []string{},
	},
}

// MC is the M-C abandon teardown of the W3″-stuck W2″ installation, on the
// accept-loss route (r4 49f6cfa3, InstallM5W3ppColdAbandon, --abandon
// w3pp-e4-cold, applied 2026-11-30 13:39:12-13:39:20Z on the accepted boot
// c1613882…; docs/reports/m5-lab02-mc-2026-11-28.md, "MC-R r4"). Every
// value was copied by script from the MC-R r4 evidence
// (m5-lab02-mc-20261130-cold-r4): the receipt line apply/output.txt line 3
// (= receipt.json; its sha256 with the trailing newline is ReceiptSHA256),
// the manifest the plan printed, and loss-decision.txt's digest. The 17
// archive targets are r4's allowlist for InstallM5W3ppColdAbandon (no
// delivery, handoff or G4 stage existed); none is in the data anchor, which
// holds only owner.json. Exact: no lab image was verified or copied, no
// special file was recorded, and the removals are the eight required
// secrets archived outside the image (the five CP files, the server CA key,
// the two tickets); the node identity went with the image. No kept
// secret-like name.
var MC = &Teardown{
	Name:           "m-c",
	Report:         "docs/reports/m5-lab02-mc-2026-11-28.md",
	Install:        m3teardown.InstallM5W3ppColdAbandon,
	Abandon:        "w3pp-e4-cold",
	ManifestSHA256: "6eb82ab6d99d91d82632176b05bdfc157e59f17ede0fbaf621ca5a3c0ca3e169",
	ReceiptSHA256:  "54dece84e0d54df5622f309f59bb135faf4ed589ca22fb8469aa752157a4b821",
	JournalSHA256:  "690b69ea714da16000f0c701103e0b81d29aa2d2dd20d257defac3e92e2a4134",
	DumpSHA256:     "ba92ed3ca1e70346b456f1a68e4f2fb80183acac23e0980ae0597f4c458a356b",
	Loss: &Loss{
		Image:                "/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		DecisionSHA256:       "689a63ccef878fecfcadfd6a852661efd22619483d953be7e062eb5d54808bf8",
		BootID:               "c1613882-bc6d-4db9-8b52-352ee9565fe3",
		HelperClose:          "never-started-after-reboot",
		RunSSHDRecreated:     []string{"plan"},
		RunningServicesAdded: []string{"fwupd.service"},
	},
	Archived: map[string]string{
		"/etc/.agents-cloud-recovery-m5-20261127/sshd-fragment.conf":                             "18c24065e0d346c87a3fed027ab69e444e513c9ec70889df9ff0aaf08ff72394",
		"/var/lib/.agents-cloud-recovery-m5-20261127/forward-home":                               "1813b92447c1b87fe338985ac5e9852b78c8ffc780055fb9edeee77b0caa6c2f",
		"/etc/.agents-cloud-recovery-m5-20261127/agents-cloud-control-plane.service.enable-link": "643a181ab7ca096924adcde765c548998ace42e8fc91e975b66bc46fb0085432",
		"/etc/.agents-cloud-recovery-m5-20261127/agents-cloud-control-plane.service":             "dc9aaaa112d71eda1e8e8e14de796f50e66ad85561c1afc3eacf16b8125ee696",
		"/etc/.agents-cloud-recovery-m5-20261127/agents-cloud-node.service":                      "a9f8d465f5fad49973d728cb5de91bf99de0e623821018807df62663e0bf5e63",
		"/etc/.agents-cloud-recovery-m5-20261127/agents-cloud-helper.service":                    "ead2f1ca7ff18887a7d0afaa375e868662670761738d7902d78bfc829a9aceac",
		"/etc/.agents-cloud-recovery-m5-20261127/agents-cloud-network.service":                   "2d3940b195b3edd9059e6ecd1d80bc6de5bbeeb4e3149f5a23d84d7d5e5f7ed9",
		"/etc/.agents-cloud-recovery-m5-20261127/services-configuration":                         "7bf37149a146220a482e23613fd013e96b94dd43ea52880f0cc11a58a6c6d931",
		"/etc/.agents-cloud-recovery-m5-20261127/input-configuration":                            "2bff890f329cc592d14ac7483f93d22c8fdb0c20af42e4c87a97c5b58265326c",
		"/etc/.agents-cloud-recovery-m5-20261127/control-plane-configuration":                    "4024380b8a1b81ca3a22bec26b3d29aaf83fa5d051a3fcb3c50ee304a4e98d7c",
		"/opt/.agents-cloud-recovery-m5-20261127/services-release":                               "55bf104522701d71a2083049258668fc431d42fe5b2d0db3c93ef6795402567d",
		"/opt/.agents-cloud-recovery-m5-20261127/input-binaries":                                 "61a30dc774371595615a3dede28e760e739086dc672163ba4621d0b0c71d5ae7",
		"/opt/.agents-cloud-recovery-m5-20261127/control-plane-binaries":                         "3a0f754812dce04351f0b41d12f05fbd7e4de25dede9d844093ebf0b01fe6bba",
		"/opt/.agents-cloud-recovery-m5-20261127/install-tool":                                   "1aab6b153785a32e6afd94b7b21fecd2647178e9b6fafb71e8e25fad96504cc1",
		"/var/lib/.agents-cloud-recovery-m5-20261127/server-ca":                                  "b8388b27d69854cfc2c4f2e9f5699b7b8bd8a0ce570b1348f53f4dbc2a8ea576",
		"/var/lib/.agents-cloud-recovery-m5-20261127/node-mount-target":                          "9e014951624e71575a3217f8d1dad98cd45d4b4d6013460520d08cc7b4cb519f",
		"/var/lib/.agents-cloud-recovery-m5-20261127/install-journal":                            "757b05e35c93e6f7662d248e63994e2829afcda11c11bdc925822ca99e4ecf4b",
	},
	Exact: &Exact{
		VerifiedInPlace: map[string]string{},
		Removals: map[string]string{
			"/etc/.agents-cloud-recovery-m5-20261127/services-configuration/ticket":                          "enrollment-ticket",
			"/etc/.agents-cloud-recovery-m5-20261127/input-configuration/ticket":                             "enrollment-ticket",
			"/etc/.agents-cloud-recovery-m5-20261127/control-plane-configuration/private/bootstrap.token":    "bootstrap-token",
			"/etc/.agents-cloud-recovery-m5-20261127/control-plane-configuration/private/database-url":       "database-url",
			"/etc/.agents-cloud-recovery-m5-20261127/control-plane-configuration/private/execution.key":      "execution-signing-key",
			"/etc/.agents-cloud-recovery-m5-20261127/control-plane-configuration/private/node-ca/ca-key.pem": "node-issuer-key",
			"/etc/.agents-cloud-recovery-m5-20261127/control-plane-configuration/private/server-key.pem":     "server-tls-key",
			"/var/lib/.agents-cloud-recovery-m5-20261127/server-ca/ca-key.pem":                               "server-ca-key",
		},
		KeptSecretLike: []string{},
	},
}

// MD is the M-D abandon teardown of the W5‴-stuck W2‴ installation (r4
// 58a3b7f3, InstallM5W5pppAbandon, --abandon w5ppp-i5, applied after the
// resume on 2026-12-01 09:52:26-09:53:23Z on boot c1613882…;
// docs/reports/m5-lab02-md-2026-12-01.md, "M-D.6" and "What the m-d purge
// binding (M5-H9) needs"). Every value was copied by script from the M-D
// resume evidence (m5-lab02-md-resume-20261201, manifest 66b30ea3…; never
// private/): the receipt line apply/output.txt line 3 (= receipt.json; its
// sha256 with the trailing newline is ReceiptSHA256, the form MB and MC pin:
// r4 writes complete.json as that canonical line), and for Exact its
// m5.lab_fs_archive and the plan's lab inventory (plan.json m5.lab_fs, 200
// paths before 02n, 02q and 03). The 20 archive targets are r4's allowlist
// for InstallM5W5pppAbandon (M-B's 20: the delivery, handoff and G4 stages
// exist; the delivery stage holds the five runs and selectors-r1.json, 46
// paths). Exact: the 13 images verified in place (the store's and the
// capture's three, the source jail's two, the target jail's three with its
// checkpoint-memory.bin, the candidate's two), the source jail's six special
// files, the nine required secrets (the only lab file a class names is
// service-agent/identity.json: no certificate recovery file, no interrupted
// identity write, every guest image verified in place), no kept secret-like
// name, and RequiredLabFiles, the two lab files the M-D.7 observer did not
// list (report deviation R3): the transition's prepared ownership record in
// the quarantine, and the release record 02n wrote.
var MD = &Teardown{
	Name:           "m-d",
	Report:         "docs/reports/m5-lab02-md-2026-12-01.md",
	Install:        m3teardown.InstallM5W5pppAbandon,
	Abandon:        "w5ppp-i5",
	ManifestSHA256: "b82495821af3a8c45ede5445c7121a2cd87119f1dbe8b1580ab386bd0bf7c8cc",
	ReceiptSHA256:  "3170736df207a148869e1cd6dd817c55beda264b8bb0e6976b3114846c13954f",
	JournalSHA256:  "73d30ef68df2093ffa83f3f8ddafa39f0b8e32d5c8dc0f620ad537746e6ad49e",
	DumpSHA256:     "a4746acc8854331f8854f4ec55b4a7d7ea3468ca635e012d793dc0f05bd10583",
	LabArchive:     LabArchive{SHA256: "a79f3f95076f8f24774510c2f60feadc56dfff0be370e70acb8cd737bff68ca5", Files: 144, Dirs: 47, Bytes: 109688122},
	Archived: map[string]string{
		"/etc/.agents-cloud-recovery-m5-20261130/sshd-fragment.conf":                             "fc77bdf62feaff24079344c6b1bb8833cf7d1a491eed7d5b71ae1d4e155f30c0",
		"/var/lib/.agents-cloud-recovery-m5-20261130/forward-home":                               "53d7cea56645a02b507de93f87f2a0795a86e422284d7b0a0cece2b1e8d7fade",
		"/etc/.agents-cloud-recovery-m5-20261130/agents-cloud-control-plane.service.enable-link": "b4c8ae6257ae27978639ec1d77e859f68474e4190aef9e8ab3ea38709cbcfee7",
		"/etc/.agents-cloud-recovery-m5-20261130/agents-cloud-control-plane.service":             "e252c92ce80a48b3035460b1ce7d4ea02ce9327fa4d8341f48074ccaddbd566d",
		"/etc/.agents-cloud-recovery-m5-20261130/agents-cloud-node.service":                      "a1e36f62a3f75b08533c6fe547317458b817eaa5768ea87ece4365f58f092ed5",
		"/etc/.agents-cloud-recovery-m5-20261130/agents-cloud-helper.service":                    "6c8b877b7e9c19ee7089272c3abe15550d781874220d2834306de2aebdc3dcfb",
		"/etc/.agents-cloud-recovery-m5-20261130/agents-cloud-network.service":                   "1c71fe247f56f4ec80cf8b370d87168929d0f6cbc4adbd68bc0a47c2bbbd01bb",
		"/etc/.agents-cloud-recovery-m5-20261130/services-configuration":                         "befdcf6abe9700927841540b6f31edb9667f30272d3cb5964619e708294e0618",
		"/etc/.agents-cloud-recovery-m5-20261130/input-configuration":                            "88f2de7059ea5deb1fa014a339e144d7e223d79c696e806b29f2dbd39dfc3273",
		"/etc/.agents-cloud-recovery-m5-20261130/control-plane-configuration":                    "78fa0ae66163e6b15d9d409a8d36e193c097f65849cfd06750f5a020e0d8c106",
		"/opt/.agents-cloud-recovery-m5-20261130/services-release":                               "037f34e18aac86a45481c54bebb4ccf0c5b5e3860af9fa66a6e44697531099b6",
		"/opt/.agents-cloud-recovery-m5-20261130/input-binaries":                                 "26a3d8ecd39a694c2cf98c8b5f27c4751d18cb06e5484c6f7d7416e55114f574",
		"/opt/.agents-cloud-recovery-m5-20261130/control-plane-binaries":                         "8941dae8ccb0846d4a143741f7e43998e32c7a62f8b0a1f4b4d00e1eb320c4c2",
		"/opt/.agents-cloud-recovery-m5-20261130/install-tool":                                   "4b3f76e6d4f2ad054de704211117497436984b802300127ccb89cf86dbaac60b",
		"/opt/.agents-cloud-recovery-m5-20261130/delivery-stage":                                 "3540802b8cb5ab445790b39f37a11224dcbd0a90ba74418cf8b7a17bdf8f0671",
		"/opt/.agents-cloud-recovery-m5-20261130/handoff-stage":                                  "26b38731f9b9dc5cadd8ddd5e80cda31a73a6cd6377faca19f52e1d6155d39c2",
		"/opt/.agents-cloud-recovery-m5-20261130/g4-fault":                                       "6c69e3ba8fa28d56d1dc3ae9e598491a4671ee685910683aad28b5a7a7422bbe",
		"/var/lib/.agents-cloud-recovery-m5-20261130/server-ca":                                  "fd98fe6123cf189f8f09d6b8155129bcc25a61c85062d02f6cb9b4b5877f8358",
		"/var/lib/.agents-cloud-recovery-m5-20261130/node-mount-target":                          "ab81164a6f7e87a8e19c26cea18bca862bf265bb17395ae50b2b8d35ebbec3a5",
		"/var/lib/.agents-cloud-recovery-m5-20261130/install-journal":                            "a804237cb2f5e25be0645241ebfe0bb3fa3513e535cdecd3341f067d40c606e6",
	},
	Exact: &Exact{
		VerifiedInPlace: map[string]string{
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/checkpoint-artifacts/85953374cbc838f3298516bfaba61ff1/data.ext4":                                                                 "29f7581b8c5e0985822e30566bc14979b21736142d8a3e12643f6111da2329bb",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/checkpoint-artifacts/85953374cbc838f3298516bfaba61ff1/memory.bin":                                                                "baea4885c17b55bf9ed2e9b1d211ab2c6be25cd2eff842bd5980f7e6c2163255",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/checkpoint-artifacts/85953374cbc838f3298516bfaba61ff1/root.ext4":                                                                 "026e9a53fc02291b2be28381133ad04ff47ed2e3226eaa1399a29ee468b629f2",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/checkpoint-captures/85953374cbc838f3298516bfaba61ff1/data.ext4":                                                                  "29f7581b8c5e0985822e30566bc14979b21736142d8a3e12643f6111da2329bb",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/checkpoint-captures/85953374cbc838f3298516bfaba61ff1/memory.bin":                                                                 "baea4885c17b55bf9ed2e9b1d211ab2c6be25cd2eff842bd5980f7e6c2163255",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/checkpoint-captures/85953374cbc838f3298516bfaba61ff1/root.ext4":                                                                  "026e9a53fc02291b2be28381133ad04ff47ed2e3226eaa1399a29ee468b629f2",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/4e17ad4dd623897b8245f42335ccc7c9/jails/firecracker/4e17ad4dd623897b8245f42335ccc7c9/root/data.ext4":             "29f7581b8c5e0985822e30566bc14979b21736142d8a3e12643f6111da2329bb",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/4e17ad4dd623897b8245f42335ccc7c9/jails/firecracker/4e17ad4dd623897b8245f42335ccc7c9/root/root.ext4":             "026e9a53fc02291b2be28381133ad04ff47ed2e3226eaa1399a29ee468b629f2",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/8f6031a36244d5309715b25455eb6fdf/jails/firecracker/8f6031a36244d5309715b25455eb6fdf/root/checkpoint-memory.bin": "baea4885c17b55bf9ed2e9b1d211ab2c6be25cd2eff842bd5980f7e6c2163255",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/8f6031a36244d5309715b25455eb6fdf/jails/firecracker/8f6031a36244d5309715b25455eb6fdf/root/data.ext4":             "29f7581b8c5e0985822e30566bc14979b21736142d8a3e12643f6111da2329bb",
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/8f6031a36244d5309715b25455eb6fdf/jails/firecracker/8f6031a36244d5309715b25455eb6fdf/root/root.ext4":             "026e9a53fc02291b2be28381133ad04ff47ed2e3226eaa1399a29ee468b629f2",
			"linux-images/candidate-aXSTmFd4/data.ext4": "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
			"linux-images/candidate-aXSTmFd4/root.ext4": "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		},
		SpecialFiles: []m3teardown.SpecialFile{
			{Path: "abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/4e17ad4dd623897b8245f42335ccc7c9/jails/firecracker/4e17ad4dd623897b8245f42335ccc7c9/root/api.socket", Kind: "unix_socket", Device: 1792, Inode: 156, UID: 200000, GID: 200000, Mode: 0o700, Links: 1, Size: 0, Major: 0, Minor: 0},
			{Path: "abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/4e17ad4dd623897b8245f42335ccc7c9/jails/firecracker/4e17ad4dd623897b8245f42335ccc7c9/root/dev/kvm", Kind: "char_device", Device: 1792, Inode: 100663432, UID: 200000, GID: 200000, Mode: 0o600, Links: 1, Size: 0, Major: 10, Minor: 232},
			{Path: "abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/4e17ad4dd623897b8245f42335ccc7c9/jails/firecracker/4e17ad4dd623897b8245f42335ccc7c9/root/dev/net/tun", Kind: "char_device", Device: 1792, Inode: 161, UID: 200000, GID: 200000, Mode: 0o600, Links: 1, Size: 0, Major: 10, Minor: 200},
			{Path: "abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/4e17ad4dd623897b8245f42335ccc7c9/jails/firecracker/4e17ad4dd623897b8245f42335ccc7c9/root/dev/urandom", Kind: "char_device", Device: 1792, Inode: 100663433, UID: 200000, GID: 200000, Mode: 0o600, Links: 1, Size: 0, Major: 1, Minor: 9},
			{Path: "abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/4e17ad4dd623897b8245f42335ccc7c9/jails/firecracker/4e17ad4dd623897b8245f42335ccc7c9/root/dev/userfaultfd", Kind: "char_device", Device: 1792, Inode: 100663434, UID: 200000, GID: 200000, Mode: 0o600, Links: 1, Size: 0, Major: 10, Minor: 257},
			{Path: "abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-disks/4e17ad4dd623897b8245f42335ccc7c9/jails/firecracker/4e17ad4dd623897b8245f42335ccc7c9/root/vsock.sock", Kind: "unix_socket", Device: 1792, Inode: 164, UID: 200000, GID: 200000, Mode: 0o700, Links: 1, Size: 0, Major: 0, Minor: 0},
		},
		Removals: map[string]string{
			"/etc/.agents-cloud-recovery-m5-20261130/services-configuration/ticket":                          "enrollment-ticket",
			"/etc/.agents-cloud-recovery-m5-20261130/input-configuration/ticket":                             "enrollment-ticket",
			"/etc/.agents-cloud-recovery-m5-20261130/control-plane-configuration/private/bootstrap.token":    "bootstrap-token",
			"/etc/.agents-cloud-recovery-m5-20261130/control-plane-configuration/private/database-url":       "database-url",
			"/etc/.agents-cloud-recovery-m5-20261130/control-plane-configuration/private/execution.key":      "execution-signing-key",
			"/etc/.agents-cloud-recovery-m5-20261130/control-plane-configuration/private/node-ca/ca-key.pem": "node-issuer-key",
			"/etc/.agents-cloud-recovery-m5-20261130/control-plane-configuration/private/server-key.pem":     "server-tls-key",
			"/var/lib/.agents-cloud-recovery-m5-20261130/server-ca/ca-key.pem":                               "server-ca-key",
			"/var/lib/agents-cloud/.recovery-m5-20261130/lab-fs/service-agent/identity.json":                 "node-identity",
		},
		KeptSecretLike: []string{},
		RequiredLabFiles: []string{
			"abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-ownership/8f6031a36244d5309715b25455eb6fdf.prepared.json",
			"workspace/persistent-network/8f6031a36244d5309715b25455eb6fdf.released.json",
		},
	},
}

// W6 is the success-path teardown of the REV_S5 reinstall (the W2⁗ install
// InstallM520261204: r4 ba8a55d6 with the staged vmctl 512132de, the W6
// resume, applied 2026-12-06 10:17:57Z on boot 629495c4…, no abandon shape;
// docs/reports/m5-lab02-w6-2026-12-04.md, "Resume (5–6 December)" and "What
// the W6 purge binding (step 15) will need"). The W2′, W2″ and W2‴
// installations never reached W6: M-B, M-C and M-D tore them down instead
// (MB, MC, MD). Every value was copied by script from the W6 resume
// evidence (m5-lab02-w6r-20261206, manifest f8c087e5…; it has no private/):
// the receipt line apply-r2/output.txt line 4 (= receipt.json; its sha256
// with the trailing newline is ReceiptSHA256, the form MB, MC and MD pin),
// and for Exact its m5.lab_fs_archive and the plan's lab inventory (plan.json
// m5.lab_fs, 455 paths before 03 added the network rollback's two records):
// identity.json is the only lab file a class names (no certificate recovery
// file, no interrupted identity write, no guest image in the inventory) and
// no secret-like name. The 21
// archive targets are r4's allowlist for InstallM520261204: M-D's 20 plus
// helper-console, the helper's guest console tail (runbook N1, m5_console.go).
// Exact: the candidate's two images verified in place, no special file (the
// success path), the nine required secrets and no kept secret-like name.
//
// The archived console tail is KEPT with the anchors (coordinator decision of
// 2026-12-06, runbook step 15): it holds escaped guest console bytes, not a
// credential, so no Secrets class names it and it is verified unchanged like
// every other kept file. It is no removal and no kept secret-like name (its
// files are <runtime>.log, 32-hex names).
var W6 = &Teardown{
	Name:           "w6",
	Report:         "docs/reports/m5-lab02-w6-2026-12-04.md",
	Install:        m3teardown.InstallM520261204,
	ManifestSHA256: "c21545895c9e4cee1ba0fa082d8db2b7e75dc0dac5133657c528b916e24cff68",
	ReceiptSHA256:  "56f175338e2ac14410a40ba7cbf09cc5599fb817c259c27f132cc4b5aed91165",
	JournalSHA256:  "249399e5cf011803359b533486a23b522fe36034525a1c6833280c31a9edbff7",
	DumpSHA256:     "21228c53b35869f49ac109eed6247e8c03ae20877bcc699e5e1487f7dbdcb4cb",
	LabArchive:     LabArchive{SHA256: "4248cb6a4c2c78cdf26c73bbf7b5160bb79a5fcb4e34ea3ccf902f100f1762fe", Files: 419, Dirs: 35, Bytes: 6768068},
	Archived: map[string]string{
		"/etc/.agents-cloud-recovery-m5-20261204/sshd-fragment.conf":                             "02b99c8ae22e33b9d19a53dbc6b453a865310b766b087453bc4a9e7d4eb6e0a3",
		"/var/lib/.agents-cloud-recovery-m5-20261204/forward-home":                               "77c2bcc049df3bf14322954b09612cd2ca7ad6999e54c657451f5291bb7a86ef",
		"/etc/.agents-cloud-recovery-m5-20261204/agents-cloud-control-plane.service.enable-link": "7e7e01b3dfd1f3ab11cb0252d07ef29f684de27814e3b535cd1221103d554d3d",
		"/etc/.agents-cloud-recovery-m5-20261204/agents-cloud-control-plane.service":             "a9117a62969bf1a191e38413acfb99fea29fecabe1e5eac20ed248759b5b6727",
		"/etc/.agents-cloud-recovery-m5-20261204/agents-cloud-node.service":                      "ee8cacab1b8a09ff78601246a35117b054791c1e2d382b15d2231f06c0bac63c",
		"/etc/.agents-cloud-recovery-m5-20261204/agents-cloud-helper.service":                    "9b3aee772f85b6daeed13b1543c71ef345a93dad943967f608cd8b18fbc69b15",
		"/etc/.agents-cloud-recovery-m5-20261204/agents-cloud-network.service":                   "d182ebe4387ddac26f59d0dce06189a78e6075496af78fdf6fb01e0134e3553b",
		"/etc/.agents-cloud-recovery-m5-20261204/services-configuration":                         "0b72cd96140997923e61d71c4fded91cda928e47b703507eed806ed2b6d58a63",
		"/etc/.agents-cloud-recovery-m5-20261204/input-configuration":                            "ae852dbf1f1fd46cf0a32b80335668ca82cb1f121ea5e943bd8d0dfab4f84694",
		"/etc/.agents-cloud-recovery-m5-20261204/control-plane-configuration":                    "f2f5d37c419409e3638106bc08e7ba0c87c7c80e88b274de4e98d5aa16d4545c",
		"/opt/.agents-cloud-recovery-m5-20261204/services-release":                               "77b56c8f1f3be8b3751aa24f1a8abd7274e9299e4423e7a226947936f5e9cd0c",
		"/opt/.agents-cloud-recovery-m5-20261204/input-binaries":                                 "ff2f037be113dfad8776057c9724703e4bb875752ec436d0f46982d53020dd7f",
		"/opt/.agents-cloud-recovery-m5-20261204/control-plane-binaries":                         "736f081db3ba80605bed226ea4f83069dbf2721bb89e9322912ced13ba0739ea",
		"/opt/.agents-cloud-recovery-m5-20261204/install-tool":                                   "b903e69360e8c8b8be85183aa5ac75f45cc87f1317c2daa44da5faad62a70a5c",
		"/opt/.agents-cloud-recovery-m5-20261204/delivery-stage":                                 "4782ad2e76943e419f8c50703fac3cc12d24f098732a3f4588cdeeffcbad123e",
		"/opt/.agents-cloud-recovery-m5-20261204/handoff-stage":                                  "58b984309fa912662851f4221aab6aadb38ba4ddebb2fc92bd90e2a0cc89740c",
		"/opt/.agents-cloud-recovery-m5-20261204/g4-fault":                                       "3bc8af410fa79a2eb51d92dbf86f44961d9fb842ea83b43ba89be2d895f54e08",
		"/var/lib/.agents-cloud-recovery-m5-20261204/server-ca":                                  "6704d0dcc96fd254c9b354d8ce11717bfac305674b2846935016fed08c7518e4",
		"/var/lib/.agents-cloud-recovery-m5-20261204/node-mount-target":                          "855386e8c7430cb5f6487afe34d04afcd627a8e6589098ae46174e5ad62c15b1",
		"/var/lib/.agents-cloud-recovery-m5-20261204/helper-console":                             "e988d9a45e144d22778bfbcd8304db5cf7f9a45c9801c446853ece59c7a82904",
		"/var/lib/.agents-cloud-recovery-m5-20261204/install-journal":                            "4f838dfa3a21b5f99c87679a937f4ecb70b7cd445fc72530daf1b29f060c7a16",
	},
	Exact: &Exact{
		VerifiedInPlace: map[string]string{
			"linux-images/candidate-aXSTmFd4/data.ext4": "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
			"linux-images/candidate-aXSTmFd4/root.ext4": "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		},
		Removals: map[string]string{
			"/etc/.agents-cloud-recovery-m5-20261204/services-configuration/ticket":                          "enrollment-ticket",
			"/etc/.agents-cloud-recovery-m5-20261204/input-configuration/ticket":                             "enrollment-ticket",
			"/etc/.agents-cloud-recovery-m5-20261204/control-plane-configuration/private/bootstrap.token":    "bootstrap-token",
			"/etc/.agents-cloud-recovery-m5-20261204/control-plane-configuration/private/database-url":       "database-url",
			"/etc/.agents-cloud-recovery-m5-20261204/control-plane-configuration/private/execution.key":      "execution-signing-key",
			"/etc/.agents-cloud-recovery-m5-20261204/control-plane-configuration/private/node-ca/ca-key.pem": "node-issuer-key",
			"/etc/.agents-cloud-recovery-m5-20261204/control-plane-configuration/private/server-key.pem":     "server-tls-key",
			"/var/lib/.agents-cloud-recovery-m5-20261204/server-ca/ca-key.pem":                               "server-ca-key",
			"/var/lib/agents-cloud/.recovery-m5-20261204/lab-fs/service-agent/identity.json":                 "node-identity",
		},
		KeptSecretLike: []string{},
	},
}

// Teardowns are the teardowns this binary knows, by --teardown name.
var Teardowns = []*Teardown{MA, MB, MC, MD, W6}

// Lookup returns the named teardown.
func Lookup(name string) (*Teardown, error) {
	for _, t := range Teardowns {
		if t.Name == name {
			return t, nil
		}
	}
	return nil, fmt.Errorf("unknown teardown %q (known: %s)", name, strings.Join(teardownNames(), ", "))
}

func teardownNames() []string {
	var out []string
	for _, t := range Teardowns {
		out = append(out, t.Name)
	}
	return out
}

var hexPin = regexp.MustCompile(`^[0-9a-f]{64}$`)

// check refuses a teardown binding that is pending or incomplete.
func (t *Teardown) check() error {
	if len(t.Pending) != 0 {
		return fmt.Errorf("refusing: teardown %s still has pending values (%s); a pin PR must fill them from %s", t.Name, strings.Join(t.Pending, "; "), t.Report)
	}
	if t.Install == nil || t.Install.M5 == nil {
		return fmt.Errorf("teardown %s is not bound to an r4 M5 installation", t.Name)
	}
	if (t.Abandon == "") != (t.Install.M5.Abandon == nil) || (t.Abandon != "" && t.Install.M5.Abandon.Name != t.Abandon) {
		return fmt.Errorf("teardown %s abandon binding differs from its installation", t.Name)
	}
	if (t.Loss != nil) != acceptLoss(t.Install) {
		return fmt.Errorf("teardown %s accept-loss binding differs from its installation", t.Name)
	}
	for _, v := range []string{t.ManifestSHA256, t.ReceiptSHA256, t.JournalSHA256, t.DumpSHA256} {
		if !hexPin.MatchString(v) {
			return fmt.Errorf("teardown %s has an unfilled sha256 value", t.Name)
		}
	}
	for k, v := range t.Archived {
		if !hexPin.MatchString(v) || !strings.HasPrefix(k, "/") {
			return fmt.Errorf("teardown %s archive binding %s is malformed", t.Name, k)
		}
	}
	if len(t.Archived) == 0 {
		return fmt.Errorf("teardown %s archive binding is empty", t.Name)
	}
	if l := t.Loss; l != nil {
		// No lab archive exists on the accept-loss route.
		if t.LabArchive != (LabArchive{}) {
			return fmt.Errorf("teardown %s binds a lab archive on the accept-loss route", t.Name)
		}
		if !strings.HasPrefix(l.Image, "/") || l.Image != t.Install.M5.Image || !hexPin.MatchString(l.DecisionSHA256) || !bootPin.MatchString(l.BootID) ||
			l.HelperClose == "" || l.RunSSHDRecreated == nil || l.RunningServicesAdded == nil {
			return fmt.Errorf("teardown %s accept-loss binding is incomplete", t.Name)
		}
		if t.Exact == nil {
			return fmt.Errorf("teardown %s exact binding is incomplete", t.Name)
		}
	} else if !hexPin.MatchString(t.LabArchive.SHA256) || t.LabArchive.Files <= 0 || t.LabArchive.Dirs <= 0 || t.LabArchive.Bytes <= 0 {
		return fmt.Errorf("teardown %s lab archive binding is empty", t.Name)
	}
	if x := t.Exact; x != nil {
		// Accept-loss: nothing was verified in place or recorded as special
		// (the map is present and empty); otherwise both are r4's lists.
		if (t.Loss == nil && len(x.VerifiedInPlace) == 0) || x.VerifiedInPlace == nil || len(x.Removals) == 0 || x.KeptSecretLike == nil {
			return fmt.Errorf("teardown %s exact binding is incomplete", t.Name)
		}
		if (t.Abandon != "" && t.Loss == nil) != (len(x.SpecialFiles) != 0) {
			return fmt.Errorf("teardown %s exact special files do not fit its mode", t.Name)
		}
		if t.Loss != nil && len(x.VerifiedInPlace) != 0 {
			return fmt.Errorf("teardown %s exact verified-in-place images on the accept-loss route", t.Name)
		}
		for k, v := range x.VerifiedInPlace {
			if !hexPin.MatchString(v) || k == "" || strings.HasPrefix(k, "/") {
				return fmt.Errorf("teardown %s exact verified-in-place binding %s is malformed", t.Name, k)
			}
		}
		classes := map[string]bool{}
		for _, s := range Secrets() {
			classes[s.Class] = true
		}
		anchors := AnchorsOf(t.Archive())
		for p, c := range x.Removals {
			in := false
			for _, a := range anchors {
				in = in || strings.HasPrefix(p, a+"/")
			}
			if !classes[c] || !in {
				return fmt.Errorf("teardown %s exact removal %s (%s) is not a class in the teardown's anchors", t.Name, p, c)
			}
			if t.Loss != nil && strings.HasPrefix(p, anchors[3]+"/") {
				return fmt.Errorf("teardown %s exact removal %s is in the data anchor; the accept-loss route archived no lab filesystem", t.Name, p)
			}
		}
		if !sort.StringsAreSorted(x.KeptSecretLike) {
			return fmt.Errorf("teardown %s exact kept secret-like names are not sorted", t.Name)
		}
		if err := t.checkRequiredLab(x); err != nil {
			return err
		}
	}
	return nil
}

// checkRequiredLab refuses a malformed RequiredLabFiles row: only with a
// lab archive, sorted and distinct, clean lab-fs relative paths, never a
// path verified in place and never a removal.
func (t *Teardown) checkRequiredLab(x *Exact) error {
	if len(x.RequiredLabFiles) == 0 {
		return nil
	}
	if t.Loss != nil {
		return fmt.Errorf("teardown %s exact required lab files on the accept-loss route", t.Name)
	}
	if !sort.StringsAreSorted(x.RequiredLabFiles) {
		return fmt.Errorf("teardown %s exact required lab files are not sorted", t.Name)
	}
	lab := AnchorsOf(t.Archive())[3] + "/" + labFS + "/"
	for i, rel := range x.RequiredLabFiles {
		_, verified := x.VerifiedInPlace[rel]
		_, removed := x.Removals[lab+rel]
		if rel == "" || rel == "." || strings.HasPrefix(rel, "/") || filepath.Clean(rel) != rel || strings.HasPrefix(rel, "../") ||
			(i > 0 && x.RequiredLabFiles[i-1] == rel) || verified || removed {
			return fmt.Errorf("teardown %s exact required lab file %q is malformed, verified in place or a removal", t.Name, rel)
		}
	}
	return nil
}

// acceptLoss reports whether an r4 installation is the accept-loss form of
// the w3pp-e4-cold shape (m3teardown ColdForm.AcceptLoss).
func acceptLoss(in *m3teardown.Installation) bool {
	return in != nil && in.M5 != nil && in.M5.Abandon != nil && in.M5.Abandon.Cold != nil && in.M5.Abandon.Cold.AcceptLoss
}

var bootPin = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// bind selects the teardown's installation in m3teardown, whose Allowlist,
// Anchors, StateDir and layout the purge reads.
func (t *Teardown) bind() error {
	if err := t.check(); err != nil {
		return err
	}
	m3teardown.Use(t.Install)
	if m3teardown.ArchiveID != t.Install.Name || m3teardown.StateDir != t.Install.Stage+"/state" {
		return fmt.Errorf("teardown binding differs: %s %s", m3teardown.ArchiveID, m3teardown.StateDir)
	}
	for i, a := range AnchorsOf(t.Install.Name) {
		if m3teardown.Anchors[i] != a {
			return fmt.Errorf("teardown anchors differ: %v", m3teardown.Anchors)
		}
	}
	return nil
}

// Archive is the installation name the teardown's anchors carry.
func (t *Teardown) Archive() string {
	if t.Install == nil {
		return ""
	}
	return t.Install.Name
}

// Stage and StateDir are the purge's own directories for this teardown.
func (t *Teardown) Stage() string    { return StageOf(t.Archive()) }
func (t *Teardown) StateDir() string { return t.Stage() + "/state" }

// TeardownState is the teardown's state directory.
func (t *Teardown) TeardownState() string { return t.Install.Stage + "/state" }

// Owner is who may own a secret file, as the install tool and the product
// created it.
type Owner string

const (
	OwnerRoot Owner = "root"
	// OwnerCP is the control-plane account the teardown bound from the
	// cp-prepare receipt (manifest control_plane_account).
	OwnerCP Owner = "control_plane_account"
	// OwnerNode is the node account 61002:61002 (the node agent's state).
	OwnerNode Owner = "node_account"
	// OwnerHelper is root:61002, the helper's files in the workspace
	// (User=root, Group=61002, internal/serviceinstall units.go).
	OwnerHelper Owner = "helper"
	// OwnerJail is a jail's runtime UID and GID (m3teardown RuntimeUIDBase).
	OwnerJail Owner = "jail_runtime"
)

// LabSource is the Source of the lab filesystem tree in the class table: the
// lab mount (the installer data_dir) r4 copied into <data anchor>/lab-fs.
const LabSource = "lab-fs"

// Secret is one reviewed class of archived secret file. Source is the
// allowlisted teardown source tree (an r4 archive entry's source, or
// LabSource); Rel is the exact path inside it, or Pattern an anchored
// regular expression over the whole relative path, for files whose names
// carry a digest or a temporary suffix. Required files must be in the
// recorded inventory; optional ones are removed only if recorded. The file
// must be owned by one of Owners and owner-only, except that ReadOnlyOK
// also admits 0444 (the restore jail's checkpoint-memory.bin).
type Secret struct {
	Class      string  `json:"class"`
	Source     string  `json:"source"`
	Rel        string  `json:"rel,omitempty"`
	Pattern    string  `json:"pattern,omitempty"`
	Required   bool    `json:"required"`
	Owners     []Owner `json:"owners"`
	ReadOnlyOK bool    `json:"read_only_ok,omitempty"`
	Why        string  `json:"why"`
}

// workspaceTree matches the runtime workspace and r4's abandon quarantine
// (the abandoned owner's entries 02q moved out of the workspace) at the lab
// filesystem root.
const workspaceTree = `(?:workspace|abandoned-[a-z0-9-]+)/`

// Secrets is the complete removal allowlist for the bound installation.
// Anything not matched here stays. The tool-created trees are bound path by
// path by r4's shape check (internal/m3teardown/shape.go), so their entries
// are required; the product trees by the product installer's completion
// journal (services-configuration) or by r4's lab filesystem rules
// (m5CheckLabFS: the node state below service-agent, the workspace by owner
// and kind). The guest image classes can only be present on a success-path
// archive below r4's 1 GiB lab archive bound: the abandon mode and the
// candidate images are verified in place and never copied
// (verified_not_copied).
func Secrets() []Secret {
	cp, ca, input, cfg := m3teardown.CPEtc, m3teardown.CADir, m3teardown.InputEtc, m3teardown.ConfigRoot
	root, cpo, node := []Owner{OwnerRoot}, []Owner{OwnerCP}, []Owner{OwnerNode}
	guest := []Owner{OwnerHelper, OwnerRoot, OwnerJail}
	return []Secret{
		{Class: "database-url", Source: cp, Rel: "private/database-url", Required: true, Owners: cpo, Why: "PostgreSQL URL with the dedicated role's password"},
		{Class: "server-tls-key", Source: cp, Rel: "private/server-key.pem", Required: true, Owners: cpo, Why: "control-plane TLS leaf private key"},
		{Class: "node-issuer-key", Source: cp, Rel: "private/node-ca/ca-key.pem", Required: true, Owners: cpo, Why: "node certificate issuer private key"},
		{Class: "execution-signing-key", Source: cp, Rel: "private/execution.key", Required: true, Owners: cpo, Why: "execution grant signing key"},
		{Class: "bootstrap-token", Source: cp, Rel: "private/bootstrap.token", Required: true, Owners: cpo, Why: "administrator bootstrap token"},
		{Class: "server-ca-key", Source: ca, Rel: "ca-key.pem", Required: true, Owners: root, Why: "server CA private key"},
		{Class: "enrollment-ticket", Source: input, Rel: "ticket", Required: true, Owners: root, Why: "node enrollment ticket copy (install tool)"},
		{Class: "enrollment-ticket", Source: cfg, Rel: "ticket", Required: true, Owners: root, Why: "node enrollment ticket copy (product installer, the one unhashed secret input)"},
		{Class: "publication-credentials", Source: cfg, Rel: "publication-credentials.json", Owners: root, Why: "publication store credentials, when installed"},
		{Class: "node-identity", Source: LabSource, Rel: "service-agent/identity.json", Required: true, Owners: node, Why: "node private key, certificate and any pending rotation key (internal/nodeclient client.go identity)"},
		// internal/nodeclient client.go: os.CreateTemp(StateDirectory, ".identity-*").
		{Class: "node-identity", Source: LabSource, Pattern: `service-agent/\.identity-[0-9]+`, Owners: node, Why: "an interrupted identity write (temporary copy of identity.json)"},
		{Class: "node-certificate-recovery", Source: LabSource, Rel: "service-agent/certificate-recovery.json", Owners: node, Why: "certificate recovery state with its private key and any superseded rotation key"},
		{Class: "node-certificate-recovery", Source: LabSource, Pattern: `service-agent/certificate-recovery-[0-9a-f]{64}\.json`, Owners: node, Why: "archived certificate recovery with its private key"},
		// internal/nodeclient certificate_recovery.go: os.CreateTemp(dir, ".certificate-recovery-").
		{Class: "node-certificate-recovery", Source: LabSource, Pattern: `service-agent/\.certificate-recovery-[0-9]+`, Owners: node, Why: "an interrupted certificate recovery write (temporary copy with its private key)"},
		// internal/checkpoint manifest.go memory.bin in the store and the
		// capture; hostruntime checkpoint_backend_linux.go's jail output
		// checkpoint-<id>-memory.bin and the restore jail's checkpoint-memory.bin (0444).
		{Class: "guest-memory-image", Source: LabSource, Pattern: workspaceTree + `(?:[^/]+/)*(?:memory\.bin|checkpoint-[0-9a-f]{32}-memory\.bin|checkpoint-memory\.bin)`, Owners: guest, ReadOnlyOK: true, Why: "raw guest RAM (every in-guest secret at suspend)"},
		// Guest disks hold the guest SSH host key and instance.json.
		{Class: "guest-disk-image", Source: LabSource, Pattern: workspaceTree + `(?:[^/]+/)*(?:root|data)\.ext4`, Owners: guest, Why: "raw guest disk (guest SSH host key, instance identity, user data)"},
	}
}

// keptGuestData are archived files that hold guest or exec data rather than
// a credential: kept as evidence and listed in the plan for review.
var keptGuestData = regexp.MustCompile(`^(?:service-agent/guest-(?:execs|files)/[^/]+\.json|` + workspaceTree + `(?:[^/]+/)*(?:[^/]+\.result\.json|state\.bin))$`)

// match reports whether rel (inside s.Source) is this secret.
func (s Secret) match(rel string) bool {
	if s.Rel != "" {
		return rel == s.Rel
	}
	return regexp.MustCompile(`^(?:` + s.Pattern + `)$`).MatchString(rel)
}

// secretLikeName are names an archived file could carry if it held key
// material that Secrets does not name. Plan lists such files for review
// (they are kept).
var secretLikeName = regexp.MustCompile(`(?i)(key|token|ticket|secret|passw|credential|identity|database-url|session|cookie)`)

func secretLikeFile(rel string) bool {
	n := rel[strings.LastIndex(rel, "/")+1:]
	if n == "authorized_keys" || strings.HasSuffix(n, ".pub") {
		return false
	}
	return secretLikeName.MatchString(n)
}

// PrintAllowlist writes the static scope without touching the host.
func PrintAllowlist(w io.Writer, t *Teardown) {
	fmt.Fprintf(w, "teardown: %s (%s)\n", t.Name, t.Report)
	if err := t.check(); err != nil {
		fmt.Fprintf(w, "binding: %v\n", err)
		return
	}
	in := t.Install
	fmt.Fprintf(w, "installation: %s (anchors %s)\n", in.Name, strings.Join(AnchorsOf(in.Name), " "))
	mode := "success path"
	if t.Abandon != "" {
		mode = "abandon " + t.Abandon
	}
	fmt.Fprintf(w, "scope: %s\n", scopeOf(t))
	if l := t.Loss; l != nil {
		fmt.Fprintf(w, "input: r4 teardown (%s, accept-loss route) state %s: receipt %s sha256 %s, manifest %s sha256 %s, %s (no lab tree settled), %s (not archived)\n",
			mode, t.TeardownState(), teardownReceipt, t.ReceiptSHA256, teardownManifest, t.ManifestSHA256, teardownSettledStep, teardownLabStep)
		fmt.Fprintf(w, "accept-loss: lab image %s removed unattached, its contents NOT ARCHIVED (loss decision sha256 %s); receipt lab_fs_unmounted false, loop_detached false, image_removed true, boot %s, helper close %s, run_sshd_recreated %v, unrelated_running_services_added %v; no %s in %s (only %s), so no lab secret to purge; any other shape refuses\n",
			l.Image, l.DecisionSHA256, l.BootID, l.HelperClose, l.RunSSHDRecreated, l.RunningServicesAdded, labFS, AnchorsOf(in.Name)[3], teardownAnchorOwner)
	} else {
		fmt.Fprintf(w, "input: r4 teardown (%s) state %s: receipt %s sha256 %s, manifest %s sha256 %s, %s, %s; lab archive %s/%s inventory %s (%d files, %d dirs, %d bytes)\n",
			mode, t.TeardownState(), teardownReceipt, t.ReceiptSHA256, teardownManifest, t.ManifestSHA256, teardownSettledStep, teardownLabStep,
			AnchorsOf(in.Name)[3], labFS, t.LabArchive.SHA256, t.LabArchive.Files, t.LabArchive.Dirs, t.LabArchive.Bytes)
	}
	m3teardown.Use(in)
	for _, s := range Secrets() {
		if t.Loss != nil && s.Source == LabSource {
			continue
		}
		name := s.Rel
		if name == "" {
			name = "/^" + s.Pattern + "$/"
		}
		req := "optional"
		if s.Required {
			req = "required"
		}
		src := s.Source
		if src == LabSource {
			src = m3teardown.RuntimeRoot + " (copied to " + AnchorsOf(in.Name)[3] + "/" + labFS + ")"
		}
		fmt.Fprintf(w, "remove: %s: %s/%s in its archive target [%s, owner %v]: %s\n", s.Class, src, name, req, s.Owners, s.Why)
	}
	if x := t.Exact; x != nil {
		fmt.Fprintf(w, "exact: lab archive verified in place, not copied: %d images; special files not copied: %d; removals: exactly %d files; kept secret-like names: exactly %d (anything else refuses)\n",
			len(x.VerifiedInPlace), len(x.SpecialFiles), len(x.Removals), len(x.KeptSecretLike))
		var rs []string
		for p := range x.Removals {
			rs = append(rs, p)
		}
		sort.Strings(rs)
		for _, p := range rs {
			fmt.Fprintf(w, "exact removal: %s: %s\n", x.Removals[p], p)
		}
		for _, rel := range x.RequiredLabFiles {
			fmt.Fprintf(w, "required: %s/%s/%s: a regular file of the lab copy as the teardown recorded it, verified present at plan, before the first removal and after the last (absent or changed refuses; kept)\n", AnchorsOf(in.Name)[3], labFS, rel)
		}
	}
	if t.Loss != nil {
		fmt.Fprintf(w, "keep: every other archived file and directory, the anchors' %s, the teardown state (manifest, steps, database dump, receipt)\n", teardownAnchorOwner)
	} else {
		fmt.Fprintf(w, "keep: every other archived file and directory (the lab filesystem's workspace records, journals, manifests, state.bin, kernels and binaries), the anchors' %s, the teardown state (manifest, steps, database dump, receipt)\n", teardownAnchorOwner)
	}
	fmt.Fprintf(w, "never touched: every other recovery anchor below %s, verified unchanged (stat-only, ctime included)\n", anchorParentList())
	fmt.Fprintf(w, "removal: unlinkat(2) of a single-link regular file whose identity (renamed trees: device, inode, owner, mode, size, sha256 as r4 recorded; lab copy: owner, mode, size, sha256 as r4 recorded, device and inode as plan observed) holds, through directory descriptors opened without following links, on ext4 or XFS only, with no mount under an anchor and no process holding it open; no overwrite (see the runbook)\n")
	fmt.Fprintf(w, "state: %s\n", t.StateDir())
}

func anchorParentList() string {
	var out []string
	for _, p := range AnchorParents {
		out = append(out, p.Dir+"/"+p.Prefix+"*")
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// scopeOf is the plan's and receipt's scope string.
func scopeOf(t *Teardown) string {
	return "unlink the allowlisted secret files the " + t.Archive() + " r4 teardown (" + t.Name + ") archived; keep every other archived file, the teardown state and every other recovery anchor"
}
