//go:build linux

package m5purge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
)

// stepRecord is one purge journal record: an intent before the unlink and a
// completion after the unlink and the directory fsync.
type stepRecord struct {
	PlanSHA256     string `json:"plan_sha256"`
	Index          int    `json:"index"`
	Path           string `json:"path"`
	Class          string `json:"class"`
	Record         Record `json:"record"`
	Removed        bool   `json:"removed,omitempty"`
	AbsentAtResume bool   `json:"absent_at_resume,omitempty"`
}

func (e *Env) stepFile(i int, kind string) string {
	return fmt.Sprintf("%s/%s/%03d.%s.json", e.Teardown.StateDir(), stepsDirName, i, kind)
}

// readStep returns whether the record exists; an existing record must be
// byte-equal to one of the accepted forms.
func (e *Env) readStep(i int, kind string, accepted ...stepRecord) (bool, stepRecord, error) {
	p := e.stepFile(i, kind)
	if ok, err := exists(e.path(p)); err != nil || !ok {
		return false, stepRecord{}, err
	}
	b, _, err := e.readRecordFile(p, 0o600, maxPurgeRecord)
	if err != nil {
		return false, stepRecord{}, fmt.Errorf("purge journal %s: %w", p, err)
	}
	for _, a := range accepted {
		if bytes.Equal(b, append(canonical(a), '\n')) {
			return true, a, nil
		}
	}
	return false, stepRecord{}, fmt.Errorf("purge journal record %s differs from the plan", p)
}

func (e *Env) loadPlan(sha string) (*Plan, error) {
	if !hexPin.MatchString(sha) {
		return nil, errors.New("exact plan sha256 required")
	}
	b, r, err := e.readRecordFile(e.Teardown.StateDir()+"/"+planName, 0o600, maxPurgeRecord)
	if err != nil {
		return nil, err
	}
	if r.SHA256 != sha {
		return nil, errors.New("purge plan differs from the reviewed sha256")
	}
	var p Plan
	if err = decodeStrict(b, &p); err != nil {
		return nil, err
	}
	if p.Version != Version || p.Scope != scopeOf(e.Teardown) || p.Installation != e.Teardown.Archive() {
		return nil, errors.New("purge plan is not bound to this purge")
	}
	return &p, nil
}

// verifyPlan re-derives everything the plan recorded from the teardown
// records and the static tables and requires it to be identical.
func (e *Env) verifyPlan(p *Plan, d *derived) error {
	same := func(a, b any) bool { return bytes.Equal(canonical(a), canonical(b)) }
	kept, guest := d.KeptSecretLike, d.KeptGuestData
	if kept == nil {
		kept = []string{}
	}
	if guest == nil {
		guest = []string{}
	}
	if !same(p.Teardown, d.Teardown) || !same(p.Secrets, Secrets()) || !same(p.KeptSecretLike, sortedCopy(kept)) || !same(p.KeptGuestData, sortedCopy(guest)) {
		return errors.New("purge plan differs from what the teardown records and the allowlist derive")
	}
	// The removals are the derived ones; a lab copy removal carries the
	// device and inode plan observed, which must be its anchor record.
	if len(p.Removals) != len(d.Removals) {
		return errors.New("purge plan removals differ from what the teardown records and the allowlist derive")
	}
	for i, r := range p.Removals {
		want := d.Removals[i]
		if r.Target == d.Teardown.Anchors[3]+"/"+labFS {
			if want.Record.Device != 0 || want.Record.Inode != 0 || r.Record.Device == 0 || r.Record.Inode == 0 || r.Record != p.Before[r.Anchor][anchorKey(r)] {
				return errors.New("purge plan lab copy removal is not bound to the inode plan observed")
			}
			want.Record.Device, want.Record.Inode = r.Record.Device, r.Record.Inode
		}
		if !same(r, want) {
			return errors.New("purge plan removals differ from what the teardown records and the allowlist derive")
		}
	}
	if len(p.RequiredLabFiles) != len(d.Teardown.LabRequired) {
		return errors.New("purge plan required lab files differ from the binding's")
	}
	for i, rf := range p.RequiredLabFiles {
		data := d.Teardown.Anchors[3]
		key := labFS + "/" + d.Teardown.LabRequired[i]
		if rf.Path != data+"/"+key || rf.Record != p.Before[data][key] {
			return errors.New("purge plan required lab files differ from the binding's")
		}
	}
	if len(p.Anchors) != len(d.Teardown.Anchors) || len(p.Before) != len(d.Teardown.Anchors) {
		return errors.New("purge plan anchors differ")
	}
	for i, st := range p.Anchors {
		if st.Path != d.Teardown.Anchors[i] {
			return errors.New("purge plan anchors differ")
		}
		before := p.Before[st.Path]
		if err := compareAnchor(st.Path, before, expectedAnchor(d, st)); err != nil {
			return fmt.Errorf("purge plan: %w", err)
		}
		if inventoryDigest(before) != st.InventorySHA256 || len(before) != st.Paths {
			return errors.New("purge plan anchor inventory digest differs")
		}
	}
	return nil
}

func sortedCopy(s []string) []string {
	out := append([]string{}, s...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func anchorKey(r Removal) string { return strings.TrimPrefix(r.Path, r.Anchor+"/") }

// checkAnchors requires every live anchor to equal the plan's inventory
// minus the removals the journal allows to be gone: completed ones must be
// gone, ones with only an intent may be either, the rest must be present.
func (e *Env) checkAnchors(p *Plan, states []AnchorState, invs map[string]Inventory, gone, maybe map[int]bool) error {
	for i, st := range states {
		ps := p.Anchors[i]
		if st.Path != ps.Path || st.FSType != ps.FSType || st.Record != ps.Record || st.OwnerRecord != ps.OwnerRecord {
			return fmt.Errorf("anchor %s identity or filesystem changed since plan", st.Path)
		}
		want := Inventory{}
		for k, r := range p.Before[st.Path] {
			want[k] = r
		}
		got := invs[st.Path]
		for _, r := range p.Removals {
			if r.Anchor != st.Path {
				continue
			}
			k := anchorKey(r)
			_, present := got[k]
			if gone[r.Index] || (maybe[r.Index] && !present) {
				delete(want, k)
			}
		}
		if err := compareAnchor(st.Path, got, want); err != nil {
			return err
		}
	}
	return nil
}

// openParent opens the directory holding a removal through directory
// descriptors from the anchor down, without following links, each component
// required to be the inode the plan recorded.
func (e *Env) openParent(p *Plan, r Removal, anchor AnchorState) (int, string, error) {
	if err := e.noSymlinkAncestors(r.Anchor); err != nil {
		return -1, "", err
	}
	fd, err := unix.Open(e.path(r.Anchor), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", err
	}
	check := func(fd int, want Record, name string) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		got, err := statRecord(&st, name)
		if err != nil {
			return err
		}
		if got.Kind != "dir" || got != want {
			return fmt.Errorf("directory %s is not the one the plan recorded", name)
		}
		return nil
	}
	if err = check(fd, anchor.Record, r.Anchor); err != nil {
		unix.Close(fd)
		return -1, "", err
	}
	parts := strings.Split(anchorKey(r), "/")
	for i, c := range parts[:len(parts)-1] {
		next, err := unix.Openat(fd, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if err != nil {
			return -1, "", err
		}
		fd = next
		key := strings.Join(parts[:i+1], "/")
		if err = check(fd, p.Before[r.Anchor][key], r.Anchor+"/"+key); err != nil {
			unix.Close(fd)
			return -1, "", err
		}
	}
	return fd, parts[len(parts)-1], nil
}

// sameInode compares a live stat with the teardown's record (everything but
// the hash).
func sameInode(st *unix.Stat_t, want Record, name string) error {
	got, err := statRecord(st, name)
	if err != nil {
		return err
	}
	want.SHA256 = ""
	if got != want {
		return fmt.Errorf("refusing %s: it is not the file the teardown recorded (%s dev %d ino %d %d:%d %o %d bytes)", name, got.Kind, got.Device, got.Inode, got.UID, got.GID, got.Mode, got.Size)
	}
	return nil
}

// remove runs one removal from whatever journal state it is in.
func (e *Env) remove(p *Plan, sha string, r Removal, anchor AnchorState, intent bool) (RemovedFile, error) {
	base := stepRecord{PlanSHA256: sha, Index: r.Index, Path: r.Path, Class: r.Class, Record: r.Record}
	doneRec := base
	doneRec.Removed = true
	dirfd, name, err := e.openParent(p, r, anchor)
	if err != nil {
		return RemovedFile{}, err
	}
	defer unix.Close(dirfd)
	var st unix.Stat_t
	err = unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		if !intent {
			return RemovedFile{}, fmt.Errorf("refusing: %s is absent without a purge intent", r.Path)
		}
		// Removed after the intent, before its completion: the directory
		// fsync is repeated before the completion is recorded (a metadata
		// write-back error is sticky on ext4 and XFS, so a later fsync does
		// not succeed over a lost entry).
		if err = unix.Fsync(dirfd); err != nil {
			return RemovedFile{}, err
		}
		doneRec.AbsentAtResume = true
		if err = e.writeNew(e.stepFile(r.Index, "done"), doneRec); err != nil {
			return RemovedFile{}, err
		}
		return RemovedFile{Removal: r, AbsentAtResume: true}, nil
	} else if err != nil {
		return RemovedFile{}, err
	}
	if err = sameInode(&st, r.Record, r.Path); err != nil {
		return RemovedFile{}, err
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return RemovedFile{}, err
	}
	f := os.NewFile(uintptr(fd), r.Path)
	sum, seen, err := hashFD(f, r.Record, r.Path)
	f.Close()
	if err != nil {
		return RemovedFile{}, err
	}
	if sum != r.Record.SHA256 {
		return RemovedFile{}, fmt.Errorf("refusing %s: its content differs from the teardown's record", r.Path)
	}
	if !intent {
		if err = e.writeNew(e.stepFile(r.Index, "intent"), base); err != nil {
			return RemovedFile{}, err
		}
	}
	if err = e.fault(fmt.Sprintf("after-intent:%d", r.Index)); err != nil {
		return RemovedFile{}, err
	}
	if err = e.checkHeld(r); err != nil {
		return RemovedFile{}, err
	}
	// Last look through the same directory descriptor: the same inode,
	// unchanged since it was hashed (ctime moves on any write, chmod, chown
	// or new link).
	var last unix.Stat_t
	if err = unix.Fstatat(dirfd, name, &last, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return RemovedFile{}, err
	}
	if err = sameInode(&last, r.Record, r.Path); err != nil {
		return RemovedFile{}, err
	}
	if last.Ctim != seen.Ctim || last.Mtim != seen.Mtim {
		return RemovedFile{}, fmt.Errorf("refusing %s: changed after it was verified", r.Path)
	}
	if err = e.fault(fmt.Sprintf("before-unlink:%d", r.Index)); err != nil {
		return RemovedFile{}, err
	}
	if err = unix.Unlinkat(dirfd, name, 0); err != nil {
		return RemovedFile{}, fmt.Errorf("unlink %s: %w", r.Path, err)
	}
	if err = e.fault(fmt.Sprintf("after-unlink:%d", r.Index)); err != nil {
		return RemovedFile{}, err
	}
	if err = unix.Fsync(dirfd); err != nil {
		return RemovedFile{}, fmt.Errorf("directory fsync after unlink of %s: %w", r.Path, err)
	}
	if err = e.fault(fmt.Sprintf("after-sync:%d", r.Index)); err != nil {
		return RemovedFile{}, err
	}
	if err = e.writeNew(e.stepFile(r.Index, "done"), doneRec); err != nil {
		return RemovedFile{}, err
	}
	return RemovedFile{Removal: r}, nil
}

// listing is the direct children of one directory taken from an anchor
// inventory (key relative to the anchor; "" for the anchor root).
func listing(inv Inventory, dir string) map[string]Record {
	out := map[string]Record{}
	for k, r := range inv {
		if k == "." {
			continue
		}
		parent := filepath.Dir(k)
		if parent == "." {
			parent = ""
		}
		if parent == dir {
			out[filepath.Base(k)] = r
		}
	}
	return out
}

// Apply re-verifies the plan from scratch and removes each planned file
// once. It is safe to re-run after an interruption: completed removals are
// verified absent, a removal with only an intent continues from the state it
// finds, and nothing outside the plan is ever removed.
func (e *Env) Apply(_ context.Context, sha string) (*Receipt, error) {
	if e.Teardown == nil {
		return nil, errors.New("no teardown bound")
	}
	if err := e.Teardown.bind(); err != nil {
		return nil, err
	}
	if err := e.prepareState(); err != nil {
		return nil, err
	}
	l, err := e.lock()
	if err != nil {
		return nil, err
	}
	defer l.Close()
	p, err := e.loadPlan(sha)
	if err != nil {
		return nil, err
	}
	d, err := e.derive()
	if err != nil {
		return nil, err
	}
	if err = e.verifyPlan(p, d); err != nil {
		return nil, err
	}
	steps := e.path(e.Teardown.StateDir() + "/" + stepsDirName)
	if ok, err := exists(steps); err != nil {
		return nil, err
	} else if !ok {
		if err = os.Mkdir(steps, 0o700); err != nil {
			return nil, err
		}
		if err = syncDir(e.path(e.Teardown.StateDir())); err != nil {
			return nil, err
		}
	}
	if st, err := lstat(steps); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != e.RootUID || st.Mode&0o7777 != 0o700 {
		return nil, errors.New("unsafe purge journal directory")
	}
	if names, err := readNames(steps); err != nil {
		return nil, err
	} else {
		allowed := map[string]bool{}
		for _, r := range p.Removals {
			allowed[filepath.Base(e.stepFile(r.Index, "intent"))] = true
			allowed[filepath.Base(e.stepFile(r.Index, "done"))] = true
		}
		for _, n := range names {
			if !allowed[n] {
				return nil, fmt.Errorf("unexpected purge journal entry %s", n)
			}
		}
	}
	journal := func() (map[int]bool, map[int]bool, error) {
		gone, maybe := map[int]bool{}, map[int]bool{}
		for _, r := range p.Removals {
			base := stepRecord{PlanSHA256: sha, Index: r.Index, Path: r.Path, Class: r.Class, Record: r.Record}
			done, absent := base, base
			done.Removed, absent.Removed, absent.AbsentAtResume = true, true, true
			in, _, err := e.readStep(r.Index, "intent", base)
			if err != nil {
				return nil, nil, err
			}
			dn, _, err := e.readStep(r.Index, "done", done, absent)
			if err != nil {
				return nil, nil, err
			}
			if dn && !in {
				return nil, nil, fmt.Errorf("purge completion without intent for %s", r.Path)
			}
			gone[r.Index], maybe[r.Index] = dn, in && !dn
		}
		return gone, maybe, nil
	}
	gone, maybe, err := journal()
	if err != nil {
		return nil, err
	}
	id, states, invs, ret, err := e.observe(d)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(ret, p.Retained) {
		return nil, errors.New("a retained anchor (another teardown's) changed since plan")
	}
	if ts, err := e.teardownState(d); err != nil || !reflect.DeepEqual(ts, p.TeardownState) {
		return nil, fmt.Errorf("the teardown state changed since plan (%v)", err)
	}
	if err = checkRequiredLab(p, d, invs); err != nil {
		return nil, err
	}
	if err = e.checkAnchors(p, states, invs, gone, maybe); err != nil {
		return nil, err
	}
	anchorOf := map[string]AnchorState{}
	for _, st := range p.Anchors {
		anchorOf[st.Path] = st
	}
	// No pending removal may be held open before the first unlink (each is
	// checked again just before its own).
	for _, r := range p.Removals {
		if !gone[r.Index] {
			if err = e.checkHeld(r); err != nil {
				return nil, err
			}
		}
	}
	var removed []RemovedFile
	for _, r := range p.Removals {
		if gone[r.Index] {
			if ok, err := exists(e.path(r.Path)); err != nil || ok {
				return nil, fmt.Errorf("purged file reappeared: %s", r.Path)
			}
			_, rec, err := e.readStep(r.Index, "done", func() []stepRecord {
				b := stepRecord{PlanSHA256: sha, Index: r.Index, Path: r.Path, Class: r.Class, Record: r.Record, Removed: true}
				a := b
				a.AbsentAtResume = true
				return []stepRecord{b, a}
			}()...)
			if err != nil {
				return nil, err
			}
			removed = append(removed, RemovedFile{Removal: r, AbsentAtResume: rec.AbsentAtResume})
			continue
		}
		rf, err := e.remove(p, sha, r, anchorOf[r.Anchor], maybe[r.Index])
		if err != nil {
			return nil, fmt.Errorf("removal %d (%s): %w", r.Index, r.Path, err)
		}
		removed = append(removed, rf)
	}
	if err = e.fault("before-receipt"); err != nil {
		return nil, err
	}
	// Final state: every planned file gone, everything else exactly as
	// before, the retained anchors and the teardown records unchanged.
	all := map[int]bool{}
	for _, r := range p.Removals {
		all[r.Index] = true
	}
	if d2, err := e.derive(); err != nil || e.verifyPlan(p, d2) != nil {
		return nil, errors.New("teardown records changed during the purge")
	}
	_, states, invs, ret, err = e.observe(d)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(ret, p.Retained) {
		return nil, errors.New("a retained anchor (another teardown's) changed during the purge")
	}
	if ts, err := e.teardownState(d); err != nil || !reflect.DeepEqual(ts, p.TeardownState) {
		return nil, fmt.Errorf("the teardown state changed during the purge (%v)", err)
	}
	if err = checkRequiredLab(p, d, invs); err != nil {
		return nil, err
	}
	if err = e.checkAnchors(p, states, invs, all, nil); err != nil {
		return nil, err
	}
	// One barrier per directory before the receipt.
	dirs := map[string]bool{}
	var listings []DirListing
	for _, r := range p.Removals {
		parent := filepath.Dir(r.Path)
		if dirs[parent] {
			continue
		}
		dirs[parent] = true
		if err = syncDir(e.path(parent)); err != nil {
			return nil, err
		}
		rel := strings.TrimPrefix(parent, r.Anchor+"/")
		listings = append(listings, DirListing{Path: parent, Before: listing(p.Before[r.Anchor], rel), After: listing(invs[r.Anchor], rel)})
	}
	rc := &Receipt{Version: Version, Scope: scopeOf(e.Teardown), Installation: e.Teardown.Archive(), Hostname: id.Hostname, VMUUID: id.ProductUUID, PlanSHA256: sha, ApplyBootID: id.BootID,
		Teardown: p.Teardown, Removed: removed, Directories: listings, AnchorsBeforeSHA256: map[string]string{}, AnchorsAfterSHA256: map[string]string{},
		AnchorsAfter: invs, Retained: p.Retained, RetainedUnchanged: true, TeardownStateUnchanged: true, FilesystemTypes: map[string]string{},
		Overwrite:              "none: unlink of the single name only; see the runbook's threat model",
		IndependentObservation: independentObservation}
	for _, st := range p.Anchors {
		rc.AnchorsBeforeSHA256[st.Path] = st.InventorySHA256
		rc.AnchorsAfterSHA256[st.Path] = inventoryDigest(invs[st.Path])
		rc.FilesystemTypes[st.Path] = fsName(st.FSType)
		rc.KeptPaths += len(invs[st.Path])
	}
	path := e.Teardown.StateDir() + "/" + receiptName
	if ok, err := exists(e.path(path)); err != nil {
		return nil, err
	} else if ok {
		b, _, err := e.readRecordFile(path, 0o600, maxPurgeRecord)
		if err != nil {
			return nil, err
		}
		var prior Receipt
		if err = decodeStrict(b, &prior); err != nil {
			return nil, err
		}
		cmp := prior
		cmp.ApplyBootID, rc.ApplyBootID = "", ""
		if !bytes.Equal(canonical(cmp), canonical(rc)) {
			return nil, errors.New("existing purge receipt differs")
		}
		return &prior, nil
	}
	if err = e.writeNew(path, rc); err != nil {
		return nil, err
	}
	return rc, nil
}

// checkRequiredLab requires every required lab file the plan listed to be
// present now with the record plan observed (inode included).
func checkRequiredLab(p *Plan, d *derived, invs map[string]Inventory) error {
	now, err := requiredLab(d, invs)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(now, p.RequiredLabFiles) {
		return errors.New("a required lab file changed since plan")
	}
	return nil
}
