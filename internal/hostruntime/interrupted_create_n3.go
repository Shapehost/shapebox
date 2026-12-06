package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Owner decision N3 (docs/decisions-brief.md, "N3. Interrupted-create safety
// rules"): the two interrupted-create windows LNX-01 recovery refused, so the
// host stayed fenced (docs/lnx-01-interrupted-create.md):
//
//   - W1, LNX-18: a create killed between its network namespace and its
//     prepared ownership record leaves kernel objects with no pinned
//     identity;
//   - W2, LNX-19: a zero-length (poisoned) start intent, route or started
//     record.
//
// Owner decision N3, 2026-12-05: both LNX-18 options ((a) for new creates,
// (b) with an operator evidence record for hosts that already have the
// window) and the LNX-19 candidate rule. This file is the seam: every N3
// rule is one field of interruptedCreateRules, and the rules are read
// nowhere else. n3Rules holds the decided set; the toggles exist so the
// tests prove each rule on its own.
type interruptedCreateRules struct {
	// PinBeforeKernel is LNX-18 option (a), for new creates. A fresh create
	// writes CreateKernelIntent (persistent-ownership/<id>.kernel-intent.json)
	// after its start intent and before `ip netns add`, pinning the creating
	// helper and boot; and every child process of the window inherits the
	// owner lock (withCreateWindowLock), so taking the owner lock proves no
	// child of the window survives (the `ip netns add` race in LNX-18).
	// Recovery then removes the window's objects by their derived names.
	PinBeforeKernel bool
	// OperatorEvidence is LNX-18 option (b), for hosts that already have the
	// window (no kernel intent): the by-name removal rule under the owner
	// lock, with a dead-helper proof and no surviving helper child, resting
	// on a reviewed operator evidence record (CKP-02 §5,
	// UnpinnedCreateEvidence).
	OperatorEvidence bool
	// DiscardEmptyStartIntent is the LNX-19 candidate rule: a zero-length
	// start intent always precedes every resource, so explicit recovery may
	// unlink it under the owner lock when no other record of the operation
	// exists. The control plane's retry then recreates the create. A
	// zero-length route or started record stays refused.
	DiscardEmptyStartIntent bool
}

// n3Rules is the decided N3 set (owner decision 2026-12-05).
var n3Rules = interruptedCreateRules{PinBeforeKernel: true, OperatorEvidence: true, DiscardEmptyStartIntent: true}

// ErrStartIntentDiscarded reports that explicit recovery discarded a
// zero-length start intent (LNX-19) instead of publishing a terminal: the
// operation is back in the "route without intent" state, which keeps its
// capacity reserved, and the control plane's retry of the same command
// completes the create. It is not a recovery receipt.
var ErrStartIntentDiscarded = errors.New("zero-length start intent discarded; the control plane retry recreates the create")

// Attribution kinds of an LNX-18 recovery (N3).
const (
	AttributionKernelIntent     = "lnx18a_kernel_intent"
	AttributionOperatorEvidence = "lnx18b_operator_evidence"
)

// CreateKernelIntent is LNX-18 option (a): the identity a fresh create pins
// before its first kernel object. Names of the window's objects are derived
// from OperationID (persistent_linux.go, network_pool_linux.go); the record
// binds them to one helper process on one boot, and the retained work
// directory the create made just before.
type CreateKernelIntent struct {
	Version       int             `json:"version"`
	Scope         string          `json:"scope"`
	OperationID   string          `json:"operation_id"`
	CommandSHA256 string          `json:"command_sha256"`
	ProfileSHA256 string          `json:"profile_sha256"`
	NetworkMode   string          `json:"network_mode"`
	BootID        string          `json:"boot_id"`
	Helper        ProcessIdentity `json:"helper"`
	Work          ObjectIdentity  `json:"work"`
	IntendedAtUTC time.Time       `json:"intended_at_utc"`
}

const createKernelIntentSuffix = ".kernel-intent.json"

func (k CreateKernelIntent) Validate() error {
	if k.Version != 1 || k.Scope != "persistent_linux_kernel_intent" || !operationPattern.MatchString(k.OperationID) || !digestPattern.MatchString(k.CommandSHA256) || !digestPattern.MatchString(k.ProfileSHA256) || (k.NetworkMode != "isolated_no_nic" && k.NetworkMode != "restricted_ipv4_egress") || !ownershipBoot.MatchString(k.BootID) || !k.Helper.Valid() || !k.Work.Valid() || !ownershipTime(k.IntendedAtUTC) {
		return ErrInvalid
	}
	return nil
}
func (k CreateKernelIntent) SHA256() (string, error) {
	if e := k.Validate(); e != nil {
		return "", e
	}
	b, e := json.Marshal(k)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func writeCreateKernelIntent(workspace string, k CreateKernelIntent) error {
	if e := k.Validate(); e != nil {
		return e
	}
	work, dir, e := ownershipDir(workspace, true)
	if e != nil {
		return e
	}
	defer work.Close()
	defer dir.Close()
	return ownershipWrite(dir, k.OperationID+createKernelIntentSuffix, k)
}

// UnpinnedCreateEvidence is LNX-18 option (b)'s operator evidence record
// (CKP-02 §5, docs/design/failed-installation-teardown.md): a reviewed
// statement for one interrupted create on one host and boot. The reviewer
// observes the window's live objects, records their identities, and attests
// condition 5 (no qualification, lab-network fixture or other tool created
// `ac`-prefixed objects on this host since boot). Recovery removes only the
// recorded objects: a present object that is not recorded, or whose identity
// differs, refuses (condition 6). A recorded object already gone is accepted,
// so a replay after a partial removal uses the same record (and the recovery
// intent that binds its hash).
//
// The record is read from unpinnedEvidenceDir, a root-only directory under
// /run: it never survives a reboot, and it is never part of a workspace.
type UnpinnedCreateEvidence struct {
	Version       int    `json:"version"`
	Scope         string `json:"scope"`
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
	Hostname      string `json:"hostname"`
	BootID        string `json:"boot_id"`
	// NoForeignObjects is condition 5, the attestation.
	NoForeignObjects bool   `json:"no_foreign_ac_objects_since_boot"`
	Reviewer         string `json:"reviewer"`
	Ticket           string `json:"ticket"`
	// The approved live identities; absent objects are omitted.
	Namespace       *ObjectIdentity `json:"namespace,omitempty"`
	Cgroup          *ObjectIdentity `json:"cgroup,omitempty"`
	HostLinkIndex   int             `json:"host_link_index,omitempty"`
	HostTableHandle int             `json:"host_table_handle,omitempty"`
}

// unpinnedEvidenceDir holds UnpinnedCreateEvidence records, one per
// operation (<operation>.json). Tests replace it.
var unpinnedEvidenceDir = "/run/agents-cloud-lnx18-evidence"

const unpinnedEvidenceLimit = 4096

func evidenceText(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// validFor checks the record against the request, the host and the boot.
func (v UnpinnedCreateEvidence) validFor(r RecoveryRequest, hostname, boot string) bool {
	if v.Version != 1 || v.Scope != "lnx18_unpinned_create_evidence" || v.OperationID != r.OperationID || v.CommandSHA256 != r.CommandSHA256 || !v.NoForeignObjects || !evidenceText(v.Reviewer) || !evidenceText(v.Ticket) || !evidenceText(v.Hostname) || v.Hostname != hostname || !ownershipBoot.MatchString(v.BootID) || v.BootID != boot || v.HostLinkIndex < 0 || v.HostTableHandle < 0 {
		return false
	}
	for _, id := range []*ObjectIdentity{v.Namespace, v.Cgroup} {
		if id != nil && !id.Valid() {
			return false
		}
	}
	return true
}

// readUnpinnedEvidence reads the operation's evidence record. found is false
// only when the directory or the record does not exist. Any unsafe inode,
// size or grammar is refused.
func readUnpinnedEvidence(id string) (UnpinnedCreateEvidence, []byte, bool, error) {
	var v UnpinnedCreateEvidence
	if !operationPattern.MatchString(id) {
		return v, nil, false, ErrInvalid
	}
	dfd, e := unix.Open(unpinnedEvidenceDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e == unix.ENOENT {
		return v, nil, false, nil
	}
	if e != nil {
		return v, nil, false, e
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	if unix.Fstat(dfd, &st) != nil || st.Uid != 0 || st.Mode&07777 != 0700 {
		return v, nil, false, ErrRecoveryRequired
	}
	fd, e := unix.Openat(dfd, id+".json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e == unix.ENOENT {
		return v, nil, false, nil
	}
	if e != nil {
		return v, nil, false, e
	}
	f := os.NewFile(uintptr(fd), id+".json")
	defer f.Close()
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > unpinnedEvidenceLimit {
		return v, nil, false, ErrRecoveryRequired
	}
	raw, e := io.ReadAll(io.LimitReader(f, unpinnedEvidenceLimit+1))
	if e != nil {
		return v, nil, false, e
	}
	if int64(len(raw)) != st.Size {
		return v, nil, false, ErrRecoveryRequired
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(&struct{}{}) != io.EOF {
		return v, nil, false, ErrRecoveryRequired
	}
	return v, raw, true, nil
}

// unpinnedAttribution is what makes the LNX-18 window's objects this create's
// under N3: the creating helper and boot pinned by the kernel intent (a), or
// a reviewed evidence record (b).
type unpinnedAttribution struct {
	Kind     string
	SHA256   string
	BootID   string
	Helper   ProcessIdentity
	Evidence *UnpinnedCreateEvidence
}

// helperPoolOwner is the pool claim owner (poolOwner) of a helper process:
// a claim the creating helper wrote carries exactly this value.
func helperPoolOwner(boot string, helper ProcessIdentity) string {
	sum := sha256.Sum256([]byte(boot + ":" + strconv.Itoa(helper.PID) + ":" + strconv.FormatUint(helper.StartTicks, 10)))
	return hex.EncodeToString(sum[:])
}

// n3BootID and n3Hostname are the host facts an attribution is
// checked against. Tests may replace them.
var n3BootID = func() (string, error) {
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return "", e
	}
	return strings.TrimSpace(string(raw)), nil
}
var n3Hostname = os.Hostname

// unpinnedAttributionFor resolves the N3 attribution of an interrupted create
// that died before its prepared record. nil means no N3 rule applies: the
// LNX-01 absence proof decides alone (nothing is removed).
func unpinnedAttributionFor(r RecoveryRequest, intent PersistentStatus, kernel *CreateKernelIntent) (*unpinnedAttribution, error) {
	if kernel != nil {
		// A kernel intent without rule (a) is a record nothing may act on.
		if !n3Rules.PinBeforeKernel {
			return nil, ErrRecoveryRequired
		}
		hash, e := kernel.SHA256()
		if e != nil || kernel.OperationID != r.OperationID || kernel.CommandSHA256 != r.CommandSHA256 || kernel.ProfileSHA256 != intent.ProfileSHA256 || kernel.NetworkMode != intent.NetworkMode || kernel.IntendedAtUTC.Before(intent.StartedAt) {
			return nil, ErrRecoveryRequired
		}
		return &unpinnedAttribution{Kind: AttributionKernelIntent, SHA256: hash, BootID: kernel.BootID, Helper: kernel.Helper}, nil
	}
	if !n3Rules.OperatorEvidence {
		return nil, nil
	}
	v, raw, found, e := readUnpinnedEvidence(r.OperationID)
	if e != nil {
		return nil, e
	}
	if !found {
		return nil, nil
	}
	boot, e := n3BootID()
	if e != nil {
		return nil, e
	}
	host, e := n3Hostname()
	if e != nil {
		return nil, e
	}
	if !v.validFor(r, host, boot) {
		return nil, ErrRecoveryRequired
	}
	sum := sha256.Sum256(raw)
	return &unpinnedAttribution{Kind: AttributionOperatorEvidence, SHA256: hex.EncodeToString(sum[:]), BootID: v.BootID, Evidence: &v}, nil
}

// discardEmptyStartIntent is the LNX-19 rule. It acts only when the
// operation's start intent is a zero-length record (the poisoned form
// writeExclusive leaves) and no other record or resource of the operation
// exists: no other lifecycle, ownership or recovery record, no retained
// disks, no restart lineage, no kernel object and no network claim (absent).
// Then the intent never committed: Start returns as soon as its write fails,
// so no resource follows it. The unlink and the directory barrier go through
// the durable seam. Called with the manager mutex and the owner lock held.
// handled is false when the intent is not zero-length (the ordinary paths
// decide).
func (m *PersistentManager) discardEmptyStartIntent(ctx context.Context, r RecoveryRequest, absent func(context.Context, Profile, string) error) (bool, error) {
	if !n3Rules.DiscardEmptyStartIntent || absent == nil {
		return false, nil
	}
	dir := filepath.Join(m.p.Workspace, "persistent")
	dfd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e == unix.ENOENT {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	defer unix.Close(dfd)
	name := r.OperationID + ".intent.json"
	var st unix.Stat_t
	if e = unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); e == unix.ENOENT {
		return false, nil
	} else if e != nil {
		return false, e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size != 0 {
		return false, nil
	}
	// Only the exact form writeExclusive creates: the helper's own 0600
	// regular file with one link.
	var dst unix.Stat_t
	if unix.Fstat(dfd, &dst) != nil || dst.Uid != uint32(os.Geteuid()) || dst.Mode&07777 != 0700 || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0600 || st.Nlink != 1 {
		return true, ErrRecoveryRequired
	}
	if e = emptyStartIntentAlone(m.p.Workspace, r.OperationID); e != nil {
		return true, e
	}
	// Every lineage record of the operation is a persistent-lineage entry
	// named with its id, which the scan above already refuses; this reads
	// the lineage through its own validating reader as a second check.
	lineage, e := readRestartLineage(m.p.Workspace)
	if e != nil {
		return true, e
	}
	if _, linked := lineage.Records[r.OperationID]; linked {
		return true, ErrRecoveryRequired
	}
	if e = absent(ctx, m.p, r.OperationID); e != nil {
		return true, e
	}
	if e = ctx.Err(); e != nil {
		return true, e
	}
	// Re-check the exact inode under the held lock before the unlink.
	var again unix.Stat_t
	if e = unix.Fstatat(dfd, name, &again, unix.AT_SYMLINK_NOFOLLOW); e != nil || again.Ino != st.Ino || again.Dev != st.Dev || again.Size != 0 {
		return true, ErrRecoveryRequired
	}
	if e = durableNamespace("unlink", "lnx19-discard:"+name, func() error { return unix.Unlinkat(dfd, name, 0) }); e != nil {
		return true, e
	}
	if e = durableSyncDir(dfd, "lnx19-discard:persistent"); e != nil {
		return true, e
	}
	return true, ErrStartIntentDiscarded
}

// emptyStartIntentDirLimit bounds each directory the LNX-19 scan reads.
const emptyStartIntentDirLimit = 65536

// emptyStartIntentMarkers are the owner-root restore and import markers
// (reboot_restore.go). Their names are fixed, so the scan reads their bytes:
// a restore or import names its operation inside them.
var emptyStartIntentMarkers = map[string]bool{restoreMarkerName: true, restorePreparedMarkerName: true, importMarkerName: true, importPreparedMarkerName: true, importDisksMarkerName: true}

// emptyStartIntentAlone refuses if anything of the operation exists in the
// owner workspace besides its start intent. It does not rely on a list of
// record families: every entry of the workspace root and of each directory
// directly under it (every family: lifecycle, ownership with its kernel
// intent and CKP-108 unspawned record, recovery, shutdown, checkpoint,
// guest, deletion, network-release and retained-disk directories) whose name
// contains the operation id refuses, except persistent/<id>.intent.json
// itself; so does a restore or import marker that names it. Restart lineage
// is checked by the caller. Any unsafe or oversized entry refuses. Like the
// journal readers (SEC-86, journal_beneath_linux.go), it pins the workspace
// once and lists and opens every family below that descriptor, never by
// path.
func emptyStartIntentAlone(workspace, id string) error {
	if !operationPattern.MatchString(id) {
		return ErrInvalid
	}
	fd, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	root := os.NewFile(uintptr(fd), workspace)
	defer root.Close()
	families, e := emptyStartIntentReadDir(root)
	if e != nil {
		return e
	}
	for _, family := range families {
		name := family.Name()
		if strings.Contains(name, id) {
			return ErrRecoveryRequired
		}
		switch {
		case family.Type()&os.ModeSymlink != 0:
			// A family exchanged with a symlink is never followed.
			return ErrRecoveryRequired
		case family.IsDir():
			dir, e := openJournalBeneath(root, name)
			if e != nil {
				return e
			}
			entries, e := emptyStartIntentReadDir(dir)
			dir.Close()
			if e != nil {
				return e
			}
			for _, entry := range entries {
				if !strings.Contains(entry.Name(), id) {
					continue
				}
				if name == "persistent" && entry.Name() == id+".intent.json" {
					continue
				}
				return ErrRecoveryRequired
			}
		case emptyStartIntentMarkers[name]:
			if !family.Type().IsRegular() {
				return ErrRecoveryRequired
			}
			f, e := openJournalAt(root, name, unix.O_RDONLY|unix.O_NONBLOCK)
			if e != nil {
				return e
			}
			var st unix.Stat_t
			if e = unix.Fstat(int(f.Fd()), &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size > unpinnedEvidenceLimit*16 {
				f.Close()
				return ErrRecoveryRequired
			}
			raw, e := io.ReadAll(io.LimitReader(f, unpinnedEvidenceLimit*16+1))
			f.Close()
			if e != nil {
				return e
			}
			if bytes.Contains(raw, []byte(id)) {
				return ErrRecoveryRequired
			}
		}
	}
	return nil
}

// emptyStartIntentReadDir lists one open directory, refusing more than
// emptyStartIntentDirLimit entries.
func emptyStartIntentReadDir(f *os.File) ([]os.DirEntry, error) {
	entries, e := f.ReadDir(emptyStartIntentDirLimit + 1)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(entries) > emptyStartIntentDirLimit {
		return nil, ErrRecoveryRequired
	}
	return entries, nil
}

type createWindowLockKey struct{}

// withCreateWindowLock marks ctx as a fresh create's LNX-18 window (N3 (a)):
// fixedCommand and networkCommand pass the held owner lock to every child
// they start under it, so the flock outlives the helper for as long as any
// such child runs. Recovery takes the same lock without blocking, so it
// cannot run while an orphan of the window may still create an object.
func withCreateWindowLock(ctx context.Context, lock *os.File) context.Context {
	if !n3Rules.PinBeforeKernel || lock == nil {
		return ctx
	}
	return context.WithValue(ctx, createWindowLockKey{}, lock)
}

// createWindowLock is the owner lock a child must inherit, or nil.
func createWindowLock(ctx context.Context) *os.File {
	f, _ := ctx.Value(createWindowLockKey{}).(*os.File)
	return f
}
