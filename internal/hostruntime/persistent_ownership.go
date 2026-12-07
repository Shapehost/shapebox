package hostruntime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// These records establish immutable provenance only. Reading them does not
// authorize recovery, process adoption, running-state claims or quota release.
type ObjectIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

func (i ObjectIdentity) Valid() bool { return i.Device != 0 && i.Inode != 0 }

type ProcessIdentity struct {
	PID        int    `json:"pid"`
	StartTicks uint64 `json:"start_ticks"`
}

func (i ProcessIdentity) Valid() bool { return i.PID > 0 && i.StartTicks > 0 }

// PersistentOwnership is the prepared record of a create.
//
// NamespaceCookie (LNX-22) is the network namespace cookie (SO_NETNS_COOKIE)
// of Namespace: a per-boot 64-bit ID the kernel takes from a counter when it
// creates the namespace and never hands out again, unlike the nsfs inode
// number, which returns to the pool when the namespace is freed. Helpers
// since LNX-22 always record it, and recovery then requires it
// (recoveryNamespaceCookie). Zero is a record from an older helper: the field
// is omitted from its JSON, so its bytes and SHA-256 are unchanged, and
// recovery keeps the (dev, inode) check alone.
type PersistentOwnership struct {
	Version              int             `json:"version"`
	Scope                string          `json:"scope"`
	OperationID          string          `json:"operation_id"`
	CommandSHA256        string          `json:"command_sha256"`
	ProfileSHA256        string          `json:"profile_sha256"`
	RuntimeProfileSHA256 string          `json:"runtime_profile_sha256"`
	NetworkMode          string          `json:"network_mode"`
	NetworkClaimSHA256   string          `json:"network_claim_sha256,omitempty"`
	RuntimeUID           uint32          `json:"runtime_uid"`
	RuntimeGID           uint32          `json:"runtime_gid"`
	BootID               string          `json:"boot_id"`
	Helper               ProcessIdentity `json:"helper"`
	Work                 ObjectIdentity  `json:"work"`
	Jail                 ObjectIdentity  `json:"jail"`
	RootDisk             ObjectIdentity  `json:"root_disk"`
	DataDisk             ObjectIdentity  `json:"data_disk"`
	Cgroup               ObjectIdentity  `json:"cgroup"`
	Namespace            ObjectIdentity  `json:"namespace"`
	NamespaceCookie      uint64          `json:"namespace_cookie,omitempty"`
	RootSize             int64           `json:"root_size"`
	DataSize             int64           `json:"data_size"`
	PreparedAtUTC        time.Time       `json:"prepared_at_utc"`
}

var ownershipBoot = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ownershipTime(t time.Time) bool {
	_, offset := t.Zone()
	return !t.IsZero() && offset == 0 && t.Year() >= 1970 && t.Year() <= 9999
}
func (r PersistentOwnership) Validate() error {
	if r.Version != 1 || r.Scope != "persistent_linux_ownership" || !operationPattern.MatchString(r.OperationID) || !digestPattern.MatchString(r.CommandSHA256) || !digestPattern.MatchString(r.ProfileSHA256) || !digestPattern.MatchString(r.RuntimeProfileSHA256) || r.RuntimeUID == 0 || r.RuntimeGID == 0 || !ownershipBoot.MatchString(r.BootID) || !r.Helper.Valid() || !ownershipTime(r.PreparedAtUTC) || r.RootSize <= 0 || r.DataSize <= 0 {
		return ErrInvalid
	}
	for _, v := range []ObjectIdentity{r.Work, r.Jail, r.RootDisk, r.DataDisk, r.Cgroup, r.Namespace} {
		if !v.Valid() {
			return ErrInvalid
		}
	}
	if r.RootDisk == r.DataDisk {
		return ErrInvalid
	}
	if r.NetworkMode == "isolated_no_nic" {
		if r.NetworkClaimSHA256 != "" {
			return ErrInvalid
		}
	} else if r.NetworkMode == "restricted_ipv4_egress" {
		if !digestPattern.MatchString(r.NetworkClaimSHA256) {
			return ErrInvalid
		}
	} else {
		return ErrInvalid
	}
	return nil
}
func (r PersistentOwnership) SHA256() (string, error) {
	if e := r.Validate(); e != nil {
		return "", e
	}
	b, e := json.Marshal(r)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

type LaunchedOwnership struct {
	Version        int             `json:"version"`
	Scope          string          `json:"scope"`
	PreparedSHA256 string          `json:"prepared_sha256"`
	OperationID    string          `json:"operation_id"`
	Process        ProcessIdentity `json:"process"`
	Executable     ObjectIdentity  `json:"executable"`
	LaunchedAt     time.Time       `json:"launched_at"`
}

func (r LaunchedOwnership) Validate(prepared PersistentOwnership) error {
	h, e := prepared.SHA256()
	if e != nil || r.Version != 1 || r.Scope != "persistent_linux_launch" || r.OperationID != prepared.OperationID || r.PreparedSHA256 != h || !r.Process.Valid() || !r.Executable.Valid() || !ownershipTime(r.LaunchedAt) || r.LaunchedAt.Before(prepared.PreparedAtUTC) {
		return ErrInvalid
	}
	return nil
}

const ownershipLimit = 16384

// Callers must hold the existing lifecycle workspace lock. These helpers never
// reacquire it. The workspace and ownership directory are pinned by descriptors. Existing
// symlinks, foreign owners, widened modes and aliased regular files fail closed.
func ownershipDir(workspace string, create bool) (*os.File, *os.File, error) {
	fd, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, nil, e
	}
	work := os.NewFile(uintptr(fd), workspace)
	fail := func(e error) (*os.File, *os.File, error) { work.Close(); return nil, nil, e }
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&07777 != 0700 {
		return fail(ErrRecoveryRequired)
	}
	if create {
		if e = durableNamespace("mkdir", "ensure:persistent-ownership", func() error { return unix.Mkdirat(fd, "persistent-ownership", 0700) }); e != nil && e != unix.EEXIST {
			return fail(e)
		}
		if e = durableSyncDirFile(work, "ensure:persistent-ownership"); e != nil {
			return fail(e)
		}
	}
	child, e := unix.Openat(fd, "persistent-ownership", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return fail(e)
	}
	dir := os.NewFile(uintptr(child), "persistent-ownership")
	if unix.Fstat(child, &st) != nil || st.Uid != 0 || st.Mode&07777 != 0700 {
		dir.Close()
		return fail(ErrRecoveryRequired)
	}
	entries, e := dir.ReadDir(3073)
	if e != nil && e != io.EOF {
		dir.Close()
		return fail(e)
	}
	if len(entries) > 3072 {
		dir.Close()
		return fail(ErrRecoveryRequired)
	}
	for _, entry := range entries {
		name := entry.Name()
		suffix := ""
		if strings.HasSuffix(name, ".prepared.json") {
			suffix = ".prepared.json"
		} else if strings.HasSuffix(name, ".containment.json") {
			suffix = ".containment.json"
		} else if strings.HasSuffix(name, ".launched.json") {
			suffix = ".launched.json"
		} else if strings.HasSuffix(name, createKernelIntentSuffix) {
			// N3, LNX-18 (a): a fresh create's kernel intent.
			suffix = createKernelIntentSuffix
		} else if strings.HasSuffix(name, ".unspawned.json") {
			// CKP-108: an unspawned guarded launch (persistent_unspawned_linux.go).
			suffix = ".unspawned.json"
		}
		if suffix == "" || !operationPattern.MatchString(strings.TrimSuffix(name, suffix)) {
			dir.Close()
			return fail(ErrRecoveryRequired)
		}
	}
	return work, dir, nil
}
func ownershipRead(dir *os.File, name string, value any) error {
	fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > ownershipLimit {
		return ErrRecoveryRequired
	}
	b, e := io.ReadAll(io.LimitReader(f, ownershipLimit+1))
	if e != nil {
		return e
	}
	if int64(len(b)) != st.Size {
		return ErrRecoveryRequired
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(&struct{}{}) != io.EOF {
		return ErrRecoveryRequired
	}
	canonical, e := json.Marshal(value)
	if e != nil || !bytes.Equal(canonical, b) {
		return ErrRecoveryRequired
	}
	if e = durableSyncFile(f, "read:"+name); e != nil {
		return e
	}
	return durableSyncDirFile(dir, "read:"+name)
}
func ownershipWrite(dir *os.File, name string, value any) error {
	b, e := json.Marshal(value)
	if e != nil || len(b) > ownershipLimit {
		return ErrInvalid
	}
	if _, e = dir.Seek(0, 0); e != nil {
		return e
	}
	entries, e := dir.ReadDir(3073)
	if e != nil && e != io.EOF {
		return e
	}
	exists := false
	for _, entry := range entries {
		if entry.Name() == name {
			exists = true
		}
	}
	if !exists && len(entries) >= 2048 {
		return ErrRecoveryRequired
	}
	fd := -1
	e = durableNamespace("create", "ownership:"+name, func() error {
		var err error
		fd, err = unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		return err
	})
	if e != nil && fd >= 0 {
		unix.Close(fd)
	}
	if errors.Is(e, unix.EEXIST) {
		var existing json.RawMessage
		if e = ownershipRead(dir, name, &existing); e != nil {
			return e
		}
		if !bytes.Equal(existing, b) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	// As in writeExclusive: a record whose write or data fsync failed is
	// truncated, so the EEXIST replay above (which fsyncs again and compares
	// bytes) can never accept bytes that a power cut may not preserve.
	poison := func(e error) error {
		if te := durableTruncate(f, 0, "poison:"+name); te != nil {
			e = errors.Join(e, te, durableNamespace("unlink", "poison:"+name, func() error { return unix.Unlinkat(int(dir.Fd()), name, 0) }))
		}
		return e
	}
	if _, e = durableWriter(f, "ownership:"+name).Write(b); e != nil {
		return poison(e)
	}
	if e = durableSyncFile(f, "ownership:"+name); e != nil {
		return poison(e)
	}
	return durableSyncDirFile(dir, "ownership:"+name)
}
func writePersistentPrepared(workspace string, r PersistentOwnership) error {
	if e := r.Validate(); e != nil {
		return e
	}
	work, dir, e := ownershipDir(workspace, true)
	if e != nil {
		return e
	}
	defer work.Close()
	defer dir.Close()
	return ownershipWrite(dir, r.OperationID+".prepared.json", r)
}
func readPersistentPrepared(workspace, id string) (PersistentOwnership, error) {
	var r PersistentOwnership
	if !operationPattern.MatchString(id) {
		return r, ErrInvalid
	}
	work, dir, e := ownershipDir(workspace, false)
	if e != nil {
		return r, e
	}
	defer work.Close()
	defer dir.Close()
	e = ownershipRead(dir, id+".prepared.json", &r)
	if e == nil && (r.OperationID != id || r.Validate() != nil) {
		e = ErrRecoveryRequired
	}
	if e == nil {
		var a PersistentContainment
		ae := ownershipRead(dir, id+".containment.json", &a)
		if ae == nil && !a.ValidFor(r) {
			e = ErrRecoveryRequired
		} else if ae != nil && !os.IsNotExist(ae) {
			e = ae
		}
	}
	return r, e
}
func writePersistentLaunched(workspace string, prepared PersistentOwnership, r LaunchedOwnership) error {
	if e := r.Validate(prepared); e != nil {
		return e
	}
	work, dir, e := ownershipDir(workspace, false)
	if e != nil {
		return e
	}
	defer work.Close()
	defer dir.Close()
	var stored PersistentOwnership
	if e = ownershipRead(dir, prepared.OperationID+".prepared.json", &stored); e != nil {
		return e
	}
	h, e := stored.SHA256()
	if e != nil || h != r.PreparedSHA256 {
		return ErrRecoveryRequired
	}
	return ownershipWrite(dir, r.OperationID+".launched.json", r)
}
func readPersistentLaunched(workspace, id string) (LaunchedOwnership, error) {
	var r LaunchedOwnership
	if !operationPattern.MatchString(id) {
		return r, ErrInvalid
	}
	work, dir, e := ownershipDir(workspace, false)
	if e != nil {
		return r, e
	}
	defer work.Close()
	defer dir.Close()
	var prepared PersistentOwnership
	if e = ownershipRead(dir, id+".prepared.json", &prepared); e != nil {
		return r, e
	}
	if prepared.OperationID != id {
		return r, ErrRecoveryRequired
	}
	e = ownershipRead(dir, id+".launched.json", &r)
	if e == nil && r.Validate(prepared) != nil {
		e = ErrRecoveryRequired
	}
	return r, e
}
