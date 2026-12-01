package m3teardown

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

const (
	stepLabArchive = "09a-lab-fs-archive"
	stepLabUnmount = "09b-lab-fs-unmount"
	stepLabDetach  = "09c-loop-detach"
	stepLabImage   = "09d-image-remove"
	stepLabDirs    = "09e-lab-dirs-remove"
)

// loopReleaseWait bounds how long a release check after losetup -d waits for
// the kernel to finish detaching before it judges; loopReleasePoll is its
// interval. Tests shorten both.
//
// Why a wait: LOOP_CLR_FD does not always detach synchronously. When the
// device has another opener (udev's probe of the change event, a blkid, the
// read-only mount's last reference being dropped), the loop driver only sets
// LO_FLAGS_AUTOCLEAR and returns success, and the detach runs in the last
// opener's close (drivers/block/loop.c v6.8: loop_clr_fd returns 0 when
// disk_openers > 1; lo_release calls __loop_clr_fd, which removes the sysfs
// loop attributes, when the last opener closes; mainline v6.8 has no
// workqueue for it). The sysfs backing_file and losetup -j keep naming the
// image until that close. This was re-read in the mainline v6.8 source
// (lab02 runs Ubuntu's 6.8.0-151, not re-read), and the cause of MC-R r2's
// observation is inferred: its release re-check right after
// losetup -d saw /dev/loop0 still holding the image, and a disk survey 20 s
// later showed no loop device and no mount. The check itself stays strict:
// a device that is still there when the wait ends refuses, as before.
var (
	loopReleaseWait = 10 * time.Second
	loopReleasePoll = 250 * time.Millisecond
)

// awaitLoopRelease re-reads the lab stack until released(state) holds or
// loopReleaseWait has passed, and returns the last state read and whether it
// was released. Every read is a fresh LabFS observation.
func awaitLoopRelease(ctx context.Context, h M5Host, released func(LabFSState) bool) (LabFSState, bool, error) {
	deadline := time.Now().Add(loopReleaseWait)
	for {
		st, err := h.LabFS(ctx)
		if err != nil {
			return st, false, err
		}
		if released(st) {
			return st, true, nil
		}
		if !time.Now().Before(deadline) {
			return st, false, nil
		}
		select {
		case <-ctx.Done():
			return st, false, ctx.Err()
		case <-time.After(loopReleasePoll):
		}
	}
}

// freedWait bounds how long the image removal waits for the data XFS to
// report the freed blocks (XFS may inactivate a large unlinked inode in the
// background); tests shorten it.
var freedWait = 120 * time.Second

// LabArchive is the record of the lab filesystem copy.
type LabArchive struct {
	Target          string            `json:"target"`
	Files           int               `json:"files"`
	Dirs            int               `json:"dirs"`
	Bytes           int64             `json:"bytes"`
	InventorySHA256 string            `json:"inventory_sha256"`
	VerifiedInPlace map[string]string `json:"verified_not_copied"`
	// NotArchived, NotArchivedWhy and LossDecisionSHA256 are the
	// accept-loss route's record: the image whose contents are not
	// archived, the manifest's statement and the decision digest.
	NotArchived        string `json:"not_archived,omitempty"`
	NotArchivedWhy     string `json:"not_archived_statement,omitempty"`
	LossDecisionSHA256 string `json:"loss_decision_sha256,omitempty"`
	// SpecialNotCopied are the abandon mode's admitted special files (a
	// socket or device node has no content); none on the success path.
	SpecialNotCopied []SpecialFile `json:"special_files_not_copied,omitempty"`
}

// M5Receipt is the r4 part of the teardown receipt.
type M5Receipt struct {
	LabArchive      LabArchive      `json:"lab_fs_archive"`
	Unmounted       bool            `json:"lab_fs_unmounted"`
	LoopDetached    bool            `json:"loop_detached"`
	ImageRemoved    bool            `json:"image_removed"`
	DataFreeBefore  uint64          `json:"data_free_bytes_before_unlink"`
	DataFreeAfter   uint64          `json:"data_free_bytes_after_unlink"`
	LabDirsRemoved  []string        `json:"lab_dirs_removed"`
	HelperClose     string          `json:"helper_close"`
	Transition      TransitionState `json:"transition"`
	Handoff         []HandoffChange `json:"handoff_changes"`
	RevokedMarker   bool            `json:"revoked_marker"`
	SecretPurge     string          `json:"secret_purge"`
	DataXFSMounted  bool            `json:"data_xfs_still_mounted"`
	PersistentMount bool            `json:"persistent_mount_records"`
	Abandon         *AbandonReceipt `json:"abandon,omitempty"`

	// DeadNode is the plan's dead node binding (the w5-i2 dead form only).
	DeadNode *DeadNodeManifest `json:"dead_node,omitempty"`
	// LiveVMM is the plan's live VMM binding (w3pp-e4 only), fenced by 02.
	LiveVMM *LiveVMMManifest `json:"live_vmm,omitempty"`
	// Cold is the plan's post-reset binding (w3pp-e4-cold only).
	Cold *ColdManifest `json:"cold,omitempty"`
	// RunSSHDRecreated lists where this run made /run/sshd (w3pp-e4-cold
	// only): "plan", "10-archive-00-sshd:before", "10-archive-00-sshd:after".
	RunSSHDRecreated []string `json:"run_sshd_recreated,omitempty"`
}

// labNormal is an inventory record without its inode identity, so a copy
// can be compared with its source.
type labNormal struct {
	Kind   string `json:"kind"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// labSkipped are the two pinned candidate images: verified in place by
// hash, never copied into the archive.
func labSkipped() map[string]string {
	c := labCandidateRel()
	return map[string]string{c + "/root.ext4": m5().RootSHA256, c + "/data.ext4": m5().DataSHA256}
}

func normalizeLab(inv Inventory, skip map[string]string) map[string]labNormal {
	out := map[string]labNormal{}
	for k, r := range inv {
		if _, ok := skip[k]; ok {
			continue
		}
		out[k] = labNormal{r.Kind, r.UID, r.GID, r.Mode, r.Size, r.SHA256}
	}
	return out
}

func labInventoryDigest(inv Inventory, skip map[string]string) string {
	return digest(canonical(normalizeLab(inv, skip)))
}

// planNetworkJournal is the plan inventory of the forwarding journal: an
// entry for M3, the lab filesystem subtree for M5.
func planNetworkJournal(m *Manifest) Inventory {
	if m.M5 != nil {
		out := Inventory{}
		rel := strings.TrimPrefix(NetworkJournal, labMount()+"/")
		for k, r := range m.M5.LabFS {
			if k == rel {
				out["."] = r
			} else if strings.HasPrefix(k, rel+"/") {
				out[strings.TrimPrefix(k, rel+"/")] = r
			}
		}
		return out
	}
	for _, en := range m.Entries {
		if en.Source == NetworkJournal {
			return en.Inventory
		}
	}
	return nil
}

// m5Guard checks the lab stack in the state this run has brought it to.
func (e *Env) m5Guard(ctx context.Context, m *Manifest, sha string) error {
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	st, err := h.LabFS(ctx)
	if err != nil {
		return err
	}
	if len(st.Persistent) != 0 || len(st.Nested) != 0 {
		return errors.New("a persistent or nested mount names the lab filesystem")
	}
	unmountIntent, _, err := e.readStep(stepLabUnmount, "intent", sha)
	if err != nil {
		return err
	}
	unmounted, _, err := e.readStep(stepLabUnmount, "done", sha)
	if err != nil {
		return err
	}
	detached, _, err := e.readStep(stepLabDetach, "done", sha)
	if err != nil {
		return err
	}
	switch {
	case m.M5.Cold != nil && m.M5.Cold.Loss != nil:
		// The accept-loss route: nothing attached or mounted, ever; the
		// image the planned inode until 09d removes it.
		if err = m5CheckLossStack(st, m.M5.Cold); err != nil {
			return err
		}
		return e.lossImageGuard(m, sha)
	case !unmountIntent && m.M5.Cold != nil:
		return m5CheckColdStack(st, m.M5.Cold)
	case !unmountIntent:
		return e.m5CheckLabStack(st, &m.M5.DataFS)
	case !unmounted:
		if len(st.Mounts) > 1 || (len(st.Mounts) == 1 && st.Mounts[0].MountID != labMountID(m)) {
			return errors.New("lab mount point changed during the unmount")
		}
	default:
		if len(st.Mounts) != 0 {
			return errors.New("lab filesystem mounted again after the unmount")
		}
	}
	if detached && (st.LoopBacking != "" || len(st.LoopsForImage) != 0) {
		return errors.New("a loop device holds the image again after the detach")
	}
	return nil
}

func (e *Env) requireDone(sha string, steps ...string) error {
	for _, s := range steps {
		if ok, _, err := e.readStep(s, "done", sha); err != nil || !ok {
			if err == nil {
				err = fmt.Errorf("step %s has not completed", s)
			}
			return err
		}
	}
	return nil
}

// stepLabArchive copies the settled lab filesystem into the data anchor
// (through an owned partial directory, verified, then renamed).
func (e *Env) stepLabArchive(ctx context.Context, m *Manifest, sha string, fwd forwardingResult, settled map[string]Inventory) (LabArchive, error) {
	if m.M5.Cold != nil && m.M5.Cold.Loss != nil {
		return e.stepLabNotArchived(ctx, m, sha, fwd)
	}
	var rec LabArchive
	target, partial := labArchiveTarget(), labArchivePartial()
	inv := settled[labMount()]
	if inv == nil {
		return rec, errors.New("no settled lab filesystem inventory")
	}
	// The pinned candidate images and the abandoned owner's guest images
	// are verified in place, never copied.
	skip, err := labInPlace(inv, m.M5.LabFS)
	if err != nil {
		return rec, err
	}
	if err = inPlaceAsPlanned(skip, m); err != nil {
		return rec, err
	}
	verify := func() (LabArchive, error) {
		got, err := e.inventory(target, e.labPolicy(), false)
		if err != nil {
			return LabArchive{}, err
		}
		if !reflect.DeepEqual(normalizeLab(got, skip), normalizeLab(inv, skip)) {
			return LabArchive{}, errors.New("lab filesystem archive differs from the settled lab filesystem")
		}
		out := LabArchive{Target: target, InventorySHA256: labInventoryDigest(got, skip), VerifiedInPlace: skip, SpecialNotCopied: archivedSpecials(m)}
		for k, r := range normalizeLab(got, skip) {
			switch {
			case k == ".":
			case r.Kind == "dir":
				out.Dirs++
			default:
				out.Files++
				out.Bytes += r.Size
			}
		}
		return out, nil
	}
	if ok, detail, err := e.readStep(stepLabArchive, "done", sha); err != nil || ok {
		if err != nil {
			return rec, err
		}
		if err = json.Unmarshal(detail, &rec); err != nil {
			return rec, err
		}
		got, err := verify()
		if err != nil || !reflect.DeepEqual(got, rec) {
			return rec, errors.New("lab filesystem archive differs from its completion record")
		}
		return rec, nil
	}
	if err := e.requireDone(sha, m5BeforeLabArchive(), stepAnchors); err != nil {
		return rec, err
	}
	if err := e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
		return rec, err
	}
	if err := e.requireStoppedUnits(ctx); err != nil {
		return rec, err
	}
	live, _, err := e.labInventory(m.M5.Abandon)
	if err != nil {
		return rec, err
	}
	if !reflect.DeepEqual(live, inv) {
		return rec, errors.New("lab filesystem changed since the services settled")
	}
	for k, want := range skip {
		if inv[k].SHA256 != want {
			return rec, fmt.Errorf("pinned lab image differs: %s", k)
		}
	}
	binding := map[string]string{"source": labMount(), "target": target, "inventory_sha256": labInventoryDigest(inv, skip)}
	if err = e.writeStep(stepLabArchive, "intent", sha, binding, true); err != nil {
		return rec, err
	}
	if ok, err := exists(e.path(target)); err != nil {
		return rec, err
	} else if !ok {
		if ok, err := exists(e.path(partial)); err != nil {
			return rec, err
		} else if ok {
			// Our own interrupted copy (the intent precedes its creation).
			r, err := e.inventoryRoot(partial)
			if err != nil || r.Kind != "dir" || r.UID != e.RootUID {
				return rec, errors.New("foreign partial lab filesystem archive")
			}
			if err = os.RemoveAll(e.path(partial)); err != nil {
				return rec, err
			}
		}
		if err = e.copyLab(inv, partial, skip); err != nil {
			return rec, err
		}
		if err = e.fault("lab-archive:before-rename"); err != nil {
			return rec, err
		}
		if err = e.Rename(e.path(partial), e.path(target)); err != nil {
			return rec, err
		}
		if err = syncDir(e.path(labDataAnchor())); err != nil {
			return rec, err
		}
	}
	if rec, err = verify(); err != nil {
		return rec, err
	}
	return rec, e.writeStep(stepLabArchive, "done", sha, rec, false)
}

// stepLabNotArchived is 09a on the accept-loss route: it copies nothing and
// records that the image's contents are not archived (the plan's
// statement and decision digest), so the drop (08) still follows a 09a
// record and the dump.
func (e *Env) stepLabNotArchived(ctx context.Context, m *Manifest, sha string, fwd forwardingResult) (LabArchive, error) {
	l := m.M5.Cold.Loss
	want := LabArchive{NotArchived: l.Image, NotArchivedWhy: l.NotArchived, LossDecisionSHA256: l.DecisionSHA256, VerifiedInPlace: map[string]string{}}
	if ok, detail, err := e.readStep(stepLabArchive, "done", sha); err != nil || ok {
		var rec LabArchive
		if err == nil && (json.Unmarshal(detail, &rec) != nil || !reflect.DeepEqual(rec, want)) {
			err = errors.New("lab archive record differs from the accept-loss binding")
		}
		return rec, err
	}
	if err := e.requireDone(sha, m5BeforeLabArchive(), stepAnchors); err != nil {
		return want, err
	}
	if err := e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
		return want, err
	}
	if ok, err := exists(e.path(labArchiveTarget())); err != nil || ok {
		return want, errors.New("a lab filesystem archive exists on the accept-loss route")
	}
	return want, e.writeStep(stepLabArchive, "done", sha, want, false)
}

// copyLab copies every settled path except the pinned images, with the
// recorded owner and mode, each file fsynced and hashed on the way.
func (e *Env) copyLab(inv Inventory, dst string, skip map[string]string) error {
	keys := make([]string, 0, len(inv))
	for k := range inv {
		if _, ok := skip[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var total int64
	if err := os.Mkdir(e.path(dst), 0o700); err != nil {
		return err
	}
	for _, k := range keys {
		r := inv[k]
		if k == "." {
			continue
		}
		src, out := filepath.Join(labMount(), k), filepath.Join(dst, k)
		switch r.Kind {
		case "dir":
			if err := os.Mkdir(e.path(out), 0o700); err != nil {
				return err
			}
		case "file":
			total += r.Size
			if total > labArchiveMaxBytes {
				return errors.New("lab filesystem archive exceeds bound")
			}
			if err := e.copyLabFile(src, out, r); err != nil {
				return err
			}
			if err := e.fault("lab-archive:after-file:" + k); err != nil {
				return err
			}
		default:
			return fmt.Errorf("refusing %s on the lab filesystem: %s", r.Kind, k)
		}
	}
	// Directory identities last, deepest first, so a restrictive mode never
	// blocks the copy of its children.
	for i := len(keys) - 1; i >= 0; i-- {
		if r := inv[keys[i]]; r.Kind == "dir" && keys[i] != "." {
			if err := e.setIdentity(filepath.Join(dst, keys[i]), r); err != nil {
				return err
			}
		}
	}
	if err := e.setIdentity(dst, inv["."]); err != nil {
		return err
	}
	return syncDir(e.path(labDataAnchor()))
}

func (e *Env) setIdentity(logical string, r Record) error {
	p := e.path(logical)
	if err := os.Lchown(p, int(r.UID), int(r.GID)); err != nil {
		return err
	}
	if err := os.Chmod(p, os.FileMode(r.Mode)); err != nil {
		return err
	}
	return syncDir(p)
}

func (e *Env) copyLabFile(src, dst string, r Record) error {
	in, err := openNoFollow(e.path(src))
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(e.path(dst), os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, r.Size+1))
	if err == nil && (n != r.Size || hex.EncodeToString(h.Sum(nil)) != r.SHA256) {
		err = fmt.Errorf("lab file changed while copying: %s", src)
	}
	if err == nil {
		err = out.Chown(int(r.UID), int(r.GID))
	}
	if err == nil {
		err = out.Chmod(os.FileMode(r.Mode))
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// stepLabUnmount unmounts the lab filesystem (never lazily) once its
// contents are archived; the mount point must then be the empty root 0700
// directory data-fs created on the data XFS.
func (e *Env) stepLabUnmount(ctx context.Context, m *Manifest, sha string, fwd forwardingResult) error {
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	unmounted := func() error {
		st, err := h.LabFS(ctx)
		if err != nil {
			return err
		}
		if len(st.Mounts) != 0 || len(st.Nested) != 0 {
			return errors.New("lab filesystem still mounted")
		}
		return nil
	}
	check := func() error {
		if err := unmounted(); err != nil {
			return err
		}
		r, err := e.inventoryRoot(labMount())
		if err != nil {
			return err
		}
		names, err := readNames(e.path(labMount()))
		if err != nil {
			return err
		}
		if r.Kind != "dir" || r.UID != e.RootUID || r.Mode != 0o700 || r.Device != m.M5.ImageDir.Device || len(names) != 0 {
			return errors.New("the lab mount point is not the empty root 0700 directory on the data XFS")
		}
		return nil
	}
	if ok, _, err := e.readStep(stepLabUnmount, "done", sha); err != nil || ok {
		if err != nil {
			return err
		}
		// Once 09e has begun (its intent is written before the first rmdir),
		// the mount point may already be gone: only require that nothing is
		// mounted there; 09e itself re-checks each directory it still finds.
		if removing, _, err := e.readStep(stepLabDirs, "intent", sha); err != nil || removing {
			if err != nil {
				return err
			}
			return unmounted()
		}
		return check()
	}
	if err = e.requireDone(sha, stepLabArchive, stepDatabase); err != nil {
		return err
	}
	if err = e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
		return err
	}
	if err = e.requireStoppedUnits(ctx); err != nil {
		return err
	}
	if err = e.writeStep(stepLabUnmount, "intent", sha, map[string]string{"mount_point": labMount(), "mount_id": labMountID(m)}, true); err != nil {
		return err
	}
	st, err := h.LabFS(ctx)
	if err != nil {
		return err
	}
	if len(st.Mounts) == 1 {
		if err = e.fault("lab-unmount:before"); err != nil {
			return err
		}
		if err = h.UnmountLab(ctx); err != nil {
			return fmt.Errorf("lab filesystem unmount refused (busy?): %w", err)
		}
	}
	if err = e.fault("lab-unmount:after"); err != nil {
		return err
	}
	if err = check(); err != nil {
		return err
	}
	return e.writeStep(stepLabUnmount, "done", sha, map[string]bool{"unmounted": true}, false)
}

// stepLabDetach detaches exactly the recorded loop device after checking
// that its backing file is the image, then requires that no loop device is
// backed by the image (losetup -j).
func (e *Env) stepLabDetach(ctx context.Context, m *Manifest, sha string, fwd forwardingResult) error {
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	gone := func() error {
		// The kernel may finish the detach after losetup -d returns
		// (loopReleaseWait): poll, then judge strictly.
		st, ok, err := awaitLoopRelease(ctx, h, func(st LabFSState) bool { return st.LoopBacking == "" && len(st.LoopsForImage) == 0 })
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("a loop device still holds the image %s after losetup -d: %v", loopReleaseWait, st.LoopsForImage)
		}
		return nil
	}
	if ok, _, err := e.readStep(stepLabDetach, "done", sha); err != nil || ok {
		if err != nil {
			return err
		}
		return gone()
	}
	if err = e.requireDone(sha, stepLabUnmount); err != nil {
		return err
	}
	if err = e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
		return err
	}
	st, err := h.LabFS(ctx)
	if err != nil {
		return err
	}
	attached := st.LoopBacking != ""
	if attached && (st.LoopBacking != m5().Image || !reflect.DeepEqual(st.LoopsForImage, []string{labLoopDevice()})) {
		return errors.New("the recorded loop device is not backed by the lab image alone; refusing to detach")
	}
	if !attached && len(st.LoopsForImage) != 0 {
		return fmt.Errorf("another loop device holds the image: %v", st.LoopsForImage)
	}
	if err = e.writeStep(stepLabDetach, "intent", sha, map[string]string{"device": labLoopDevice(), "backing_file": m5().Image}, true); err != nil {
		return err
	}
	if attached {
		if err = h.DetachLoop(ctx); err != nil {
			return err
		}
		if err = e.fault("lab-detach:after"); err != nil {
			return err
		}
	}
	if err = gone(); err != nil {
		return err
	}
	return e.writeStep(stepLabDetach, "done", sha, map[string]bool{"detached": true}, false)
}

type imageRemoval struct {
	FreeBefore uint64 `json:"data_free_bytes_before"`
	FreeAfter  uint64 `json:"data_free_bytes_after,omitempty"`
}

// stepLabImage removes the image (the planned inode, no loop device holding
// it) and requires the data XFS's free space to rise by its size.
func (e *Env) stepLabImage(ctx context.Context, m *Manifest, sha string, fwd forwardingResult) (imageRemoval, error) {
	var rec imageRemoval
	h, err := e.m5Host()
	if err != nil {
		return rec, err
	}
	if ok, detail, err := e.readStep(stepLabImage, "done", sha); err != nil || ok {
		if err == nil {
			err = json.Unmarshal(detail, &rec)
		}
		if err == nil {
			if ok, _ := exists(e.path(m5().Image)); ok {
				err = errors.New("lab image reappeared")
			}
		}
		return rec, err
	}
	if m.M5.Cold != nil && m.M5.Cold.Loss != nil {
		// The accept-loss route: no 09c; the image goes only after the dump
		// is re-verified on disk and the drop is journaled.
		if err = e.fault("lab-image:before"); err != nil {
			return rec, err
		}
		if err = e.lossDumpVerified(sha); err != nil {
			return rec, err
		}
	} else if err = e.requireDone(sha, stepLabDetach); err != nil {
		return rec, err
	}
	if err = e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
		return rec, err
	}
	st, err := h.LabFS(ctx)
	if err != nil {
		return rec, err
	}
	if len(st.LoopsForImage) != 0 || st.LoopBacking == m5().Image || (st.LoopBacking != "" && (m.M5.Cold == nil || m.M5.Cold.Loss == nil)) {
		return rec, errors.New("a loop device holds the image; removing it would free nothing")
	}
	intent, detail, err := e.readStep(stepLabImage, "intent", sha)
	if err != nil {
		return rec, err
	}
	present, err := exists(e.path(m5().Image))
	if err != nil {
		return rec, err
	}
	if intent {
		if err = json.Unmarshal(detail, &rec); err != nil {
			return rec, err
		}
	} else {
		if !present {
			return rec, errors.New("lab image missing before its removal")
		}
		rec.FreeBefore = st.DataFree
		if err = e.writeStep(stepLabImage, "intent", sha, rec, true); err != nil {
			return rec, err
		}
		if err = e.fault("lab-image:after-intent"); err != nil {
			return rec, err
		}
	}
	if present {
		img, _, err := e.stat(m5().Image)
		if err != nil {
			return rec, err
		}
		if img != m.M5.Image {
			return rec, errors.New("lab image is not the planned inode")
		}
		if m.M5.Cold != nil && m.M5.Cold.Loss != nil {
			if err = e.lossImageIs(img, m.M5.Cold.Loss); err != nil {
				return rec, err
			}
		}
		if err = os.Remove(e.path(m5().Image)); err != nil {
			return rec, err
		}
		if err = syncDir(e.path(m5().ImageDir)); err != nil {
			return rec, err
		}
		if err = e.fault("lab-image:after-unlink"); err != nil {
			return rec, err
		}
	}
	want := rec.FreeBefore + uint64(m5().ImageBytes) - freedSlackBytes
	deadline := time.Now().Add(freedWait)
	for {
		if st, err = h.LabFS(ctx); err != nil {
			return rec, err
		}
		if st.DataFree >= want {
			break
		}
		if time.Now().After(deadline) {
			return rec, fmt.Errorf("the data XFS did not get the image's space back (free %d, need %d): a holder may remain", st.DataFree, want)
		}
		time.Sleep(time.Second)
	}
	rec.FreeAfter = st.DataFree
	return rec, e.writeStep(stepLabImage, "done", sha, rec, false)
}

// stepLabDirs removes the two lab directories data-fs created on the data
// XFS: the image directory and the mount point, both empty.
func (e *Env) stepLabDirs(ctx context.Context, m *Manifest, sha string, fwd forwardingResult) ([]string, error) {
	dirs := []string{m5().ImageDir, labMount()}
	if ok, _, err := e.readStep(stepLabDirs, "done", sha); err != nil || ok {
		if err == nil {
			for _, d := range dirs {
				if ok, _ := exists(e.path(d)); ok {
					return nil, fmt.Errorf("lab directory reappeared: %s", d)
				}
			}
		}
		return dirs, err
	}
	if err := e.requireDone(sha, stepLabImage); err != nil {
		return nil, err
	}
	if err := e.guardStep(ctx, m, sha, fwd.Snapshot); err != nil {
		return nil, err
	}
	if err := e.writeStep(stepLabDirs, "intent", sha, dirs, true); err != nil {
		return nil, err
	}
	for _, d := range dirs {
		ok, err := exists(e.path(d))
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		r, err := e.inventoryRoot(d)
		if err != nil {
			return nil, err
		}
		names, err := readNames(e.path(d))
		if err != nil {
			return nil, err
		}
		if r.Kind != "dir" || r.UID != e.RootUID || r.Mode != 0o700 || r.Device != m.M5.ImageDir.Device || len(names) != 0 {
			return nil, fmt.Errorf("lab directory is not the empty root 0700 directory: %s", d)
		}
		if err = os.Remove(e.path(d)); err != nil {
			return nil, err
		}
		if err = e.fault("lab-dirs:after-remove:" + d); err != nil {
			return nil, err
		}
	}
	if err := syncDir(e.path(DataRoot)); err != nil {
		return nil, err
	}
	return dirs, e.writeStep(stepLabDirs, "done", sha, dirs, false)
}

// helperClose records how the helper ended after its stop, once: the record
// is written before verifyServiceGone's reset-failed, which sets Result back
// to success and so erases the distinction (a rerun reads the record).
func (e *Env) helperClose(ctx context.Context, sha string) (string, error) {
	if ok, detail, err := e.readStep(stepHelperStop, "close", sha); err != nil || ok {
		var form string
		if err == nil && (json.Unmarshal(detail, &form) != nil || !helperCloseAccepted(form)) {
			err = errors.New("helper close record is malformed")
		}
		return form, err
	}
	form, err := e.helperCloseForm(ctx)
	if err != nil {
		return "", err
	}
	return form, e.writeStep(stepHelperStop, "close", sha, form, false)
}

// helperCloseForm checks how the helper ended after its stop. Only a clean
// exit is accepted: an exit with status 0 (or a unit that never ran: code and
// status 0). Result=success alone is not enough, because reset-failed sets it
// on any failed unit and systemd also counts a SIGTERM death as success.
//
// The helper's shutdown after a settled transition is clean since #498
// (stopCheckpointLocked reads the successor projection): the K.3-cleaned
// lineage r4 tears down closes with status 0. An unsettled transition or a
// claimed resume still makes the helper exit with status 1 (recovery
// required), and that is refused like any other unexpected exit. So is a
// lineage settled through a failure path (a terminal, ambiguous or
// never-launched transition family): hostruntime's transitionHistorySettled
// keeps that shutdown at status 1. r4 does not tear such a state down; the
// refusal names the escalation (the runbook's stop table).
func (e *Env) helperCloseForm(ctx context.Context) (string, error) {
	h, err := e.m5Host()
	if err != nil {
		return "", err
	}
	u, err := e.Host.Unit(ctx, HelperUnit)
	if err != nil {
		return "", err
	}
	d, err := h.UnitDetail(ctx, HelperUnit)
	if err != nil {
		return "", err
	}
	if coldForm() != nil {
		// The post-reset form: the helper never ran on this boot, and r4's
		// stop of the inactive unit was a no-op.
		if u.ActiveState == "inactive" && u.MainPID == 0 && neverStarted(d) {
			return helperCloseCold, nil
		}
		b, _ := json.Marshal(d)
		return "", fmt.Errorf("refusing: the helper is %s/%s %s, not never started on boot %s; stop and escalate", u.ActiveState, u.SubState, b, runBootID())
	}
	transitioning := m5Abandon() != nil && m5Abandon().Kind == AbandonTransitioning
	if u.ActiveState == "inactive" && u.MainPID == 0 && d.Result == "success" && d.ExecMainStatus == 0 && (d.ExecMainCode == 1 || d.ExecMainCode == 0) {
		if transitioning {
			// The w5ppp-i5 helper keeps the transition's manager registered
			// with the attempt resuming, so its shutdown sees an unsettled
			// projection: a clean close means another state.
			return "", errors.New("refusing: the transitioning shape's helper closed cleanly, but its unsettled transition must close it with status 1 (recovery-required-abandon); a clean close means the helper's state differs from the bound shape: stop and escalate")
		}
		return "clean", nil
	}
	// Abandon: a status-1 exit (code 1 = exited, never a signal) is the
	// other accepted form, as a failed unit or after reset-failed. The code
	// predicts a clean close here (m5_abandon.go); status 1 does not name
	// the error, and the unmodified drain at 03 judges what is left.
	if m5Abandon() != nil && u.MainPID == 0 && (u.ActiveState == "failed" || u.ActiveState == "inactive") && d.ExecMainCode == 1 && d.ExecMainStatus == 1 &&
		(d.Result == "exit-code" || (d.Result == "success" && u.ActiveState == "inactive")) {
		return helperCloseRecovery, nil
	}
	b, _ := json.Marshal(d)
	hint := ""
	if d.ExecMainCode == 1 && d.ExecMainStatus == 1 {
		// Also after an operator's reset-failed (Result=success, status kept).
		hint = " (the helper's close error, exit status 1: recovery required, an unsettled transition, a claimed resume or a failure-path transition family)"
	}
	return "", fmt.Errorf("helper ended its stop in an unaccepted form %s/%s %s%s; r4 tears down only a helper that closed cleanly: stop and escalate (a separate reviewed decision), do not reset-failed and rerun", u.ActiveState, u.SubState, b, hint)
}

// m5Finish verifies the lab stack is gone and builds the receipt section.
func (e *Env) m5Finish(ctx context.Context, m *Manifest, sha string) (*M5Receipt, error) {
	h, err := e.m5Host()
	if err != nil {
		return nil, err
	}
	st, err := h.LabFS(ctx)
	if err != nil {
		return nil, err
	}
	// (The accept-loss route never attached the data-fs receipt's device:
	// only a device backed by the image counts there.)
	loss := m.M5.Cold != nil && m.M5.Cold.Loss != nil
	if len(st.Mounts) != 0 || len(st.Nested) != 0 || (st.LoopBacking != "" && !loss) || st.LoopBacking == m5().Image || len(st.LoopsForImage) != 0 || len(st.Persistent) != 0 {
		return nil, errors.New("lab filesystem, loop device or a persistent mount record remains")
	}
	if st.DataMounts != 1 || st.DataMount.Source != m5().SharedSource {
		return nil, errors.New("the data XFS is no longer mounted as planned")
	}
	for _, p := range []string{m5().Image, m5().ImageDir, labMount()} {
		if ok, err := exists(e.path(p)); err != nil || ok {
			return nil, fmt.Errorf("lab path remains: %s", p)
		}
	}
	// The accept-loss route mounted and attached nothing: nothing was
	// unmounted or detached.
	r := &M5Receipt{Unmounted: !loss, LoopDetached: !loss, ImageRemoved: true, Transition: m.M5.Transition, Handoff: m.M5.Handoff, RevokedMarker: m.M5.RevokedSeen, DeadNode: m.M5.DeadNode, LiveVMM: m.M5.LiveVMM, Cold: m.M5.Cold,
		SecretPurge: "not an r4 input (M5-H9): r4 purges nothing; the archived secrets stay in the anchors until the separate reviewed purge after M.6", DataXFSMounted: true}
	var detail json.RawMessage
	var ok bool
	if ok, detail, err = e.readStep(stepLabArchive, "done", sha); err != nil || !ok || json.Unmarshal(detail, &r.LabArchive) != nil {
		return nil, errors.New("lab archive record missing")
	}
	var img imageRemoval
	if ok, detail, err = e.readStep(stepLabImage, "done", sha); err != nil || !ok || json.Unmarshal(detail, &img) != nil {
		return nil, errors.New("image removal record missing")
	}
	r.DataFreeBefore, r.DataFreeAfter = img.FreeBefore, img.FreeAfter
	if ok, detail, err = e.readStep(stepLabDirs, "done", sha); err != nil || !ok || json.Unmarshal(detail, &r.LabDirsRemoved) != nil {
		return nil, errors.New("lab directory removal record missing")
	}
	var stop map[string]string
	if ok, detail, err = e.readStep(stepHelperStop, "done", sha); err != nil || !ok || json.Unmarshal(detail, &stop) != nil {
		return nil, errors.New("helper stop record missing")
	}
	r.HelperClose = stop["helper_close"]
	if r.RunSSHDRecreated, err = e.runSSHDRecreatedBy(m, sha); err != nil {
		return nil, err
	}
	if m.M5.Abandon != nil {
		if r.Abandon, err = e.abandonReceipt(m, sha); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// m5BeforeLabArchive is the step the anchors and the lab archive follow: the
// database step on the success path; the dump in the abandon mode, whose
// database step follows the archive (every archive before every removal).
func m5BeforeLabArchive() string {
	if m5Abandon() != nil {
		return stepDump
	}
	return stepDatabase
}

// helperCloseRecovery is the abandon mode's second accepted helper close.
const helperCloseRecovery = "recovery-required-abandon"

func helperCloseAccepted(form string) bool {
	if coldForm() != nil {
		return form == helperCloseCold
	}
	if a := m5Abandon(); a != nil && a.Kind == AbandonTransitioning {
		return form == helperCloseRecovery
	}
	return form == "clean" || (m5Abandon() != nil && form == helperCloseRecovery)
}
