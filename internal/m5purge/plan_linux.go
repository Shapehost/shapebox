//go:build linux

package m5purge

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

// checkHost binds the host and refuses a teardown still running.
func (e *Env) checkHost() (Identity, error) {
	if e.Identity == nil {
		return Identity{}, errors.New("host identity unavailable")
	}
	id, err := e.Identity()
	if err != nil {
		return id, err
	}
	if id.Hostname != m3teardown.Hostname || id.ProductUUID != m3teardown.VMUUID {
		return id, fmt.Errorf("wrong host %q uuid %q", id.Hostname, id.ProductUUID)
	}
	// The teardown holds an exclusive flock on its lock for its whole run.
	lock := e.teardownPath(teardownLock)
	if err := e.noSymlinkAncestors(lock); err != nil {
		return id, err
	}
	f, err := openNoFollow(e.path(lock))
	if err != nil {
		return id, fmt.Errorf("teardown lock: %w", err)
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return id, err
	}
	if r, err := statRecord(&st, lock); err != nil || r.Kind != "file" || r.UID != e.RootUID || r.Mode != 0o600 || r.Size != 0 {
		return id, errors.New("unsafe teardown lock")
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return id, errors.New("the teardown is running (its lock is held)")
	}
	unix.Flock(int(f.Fd()), unix.LOCK_UN)
	return id, nil
}

// retainedAnchors lists every other teardown's anchor: an entry of an anchor
// parent with the anchor prefix that is not one of the bound four.
func (e *Env) retainedAnchors() ([]string, error) {
	bound := AnchorsOf(e.Teardown.Archive())
	var out []string
	for _, p := range AnchorParents {
		names, err := readNames(e.path(p.Dir))
		if err != nil {
			return nil, fmt.Errorf("anchor parent %s: %w", p.Dir, err)
		}
		for _, n := range names {
			a := p.Dir + "/" + n
			if strings.HasPrefix(n, p.Prefix) && !contains(bound, a) {
				out = append(out, a)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// checkMounts refuses any mount at or below an anchor (bound or retained),
// the purge stage or the teardown state: unlink there could act on another
// filesystem, and a retained anchor's stat walk would not see below it.
func (e *Env) checkMounts(retained []string) error {
	if e.Mounts == nil {
		return errors.New("mount table unavailable")
	}
	mounts, err := e.Mounts()
	if err != nil {
		return err
	}
	guarded := append(append(append([]string(nil), AnchorsOf(e.Teardown.Archive())...), retained...), e.Teardown.Stage(), e.Teardown.TeardownState())
	for _, mnt := range mounts {
		for _, g := range guarded {
			if under(mnt, e.path(g)) {
				return fmt.Errorf("refusing mount at %s", mnt)
			}
		}
	}
	return nil
}

func fsName(t int64) string {
	switch t {
	case FSExt4:
		return "ext4"
	case FSXFS:
		return "xfs"
	}
	return fmt.Sprintf("0x%x", t)
}

// anchorState observes one anchor: a root 0700 directory holding exactly its
// owner record and its archived targets, on ext4 or XFS.
func (e *Env) anchorState(a string, d *derived) (AnchorState, Inventory, error) {
	st := AnchorState{Path: a}
	if e.FSType == nil {
		return st, nil, errors.New("filesystem type unavailable")
	}
	inv, err := e.inventory(a)
	if err != nil {
		return st, nil, fmt.Errorf("anchor %s: %w", a, err)
	}
	root := inv["."]
	if root.Kind != "dir" || root.UID != e.RootUID || root.GID != e.RootGID || root.Mode != 0o700 {
		return st, nil, fmt.Errorf("unsafe anchor %s", a)
	}
	if st.FSType, err = e.FSType(e.path(a)); err != nil {
		return st, nil, err
	}
	if st.FSType != FSExt4 && st.FSType != FSXFS {
		return st, nil, fmt.Errorf("anchor %s is on filesystem %s; only ext4 and XFS are reviewed", a, fsName(st.FSType))
	}
	owner, ok := inv[teardownAnchorOwner]
	if !ok || owner.Kind != "file" || owner.UID != e.RootUID || owner.GID != e.RootGID || owner.Mode != 0o600 || owner.SHA256 != digest(d.Owner) {
		return st, nil, fmt.Errorf("anchor %s owner record is not the %s teardown's", a, e.Teardown.Archive())
	}
	st.Record, st.OwnerRecord = root, owner
	st.InventorySHA256, st.Paths = inventoryDigest(inv), len(inv)
	return st, inv, nil
}

// copied reports whether an anchor key is in the lab filesystem copy, whose
// expected records carry no inode identity.
func copied(k string) bool { return under(k, labFS) }

// compareAnchor requires a live anchor inventory to equal the expected one:
// the same paths; each renamed path with the same record, each lab copy path
// with the same normalized record on the anchor's own device.
func compareAnchor(a string, got, want Inventory) error {
	dev := got["."].Device
	for k, r := range want {
		g, ok := got[k]
		if !ok {
			return fmt.Errorf("archived path missing or removed: %s/%s", a, k)
		}
		if copied(k) && r.Device == 0 && r.Inode == 0 {
			if normal(g) != normal(r) || g.Device != dev || g.Target != "" {
				return fmt.Errorf("lab archive path differs from the settled record: %s/%s", a, k)
			}
			continue
		}
		if g != r {
			return fmt.Errorf("archived path differs from the teardown's record: %s/%s", a, k)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			return fmt.Errorf("unexpected path in anchor: %s/%s", a, k)
		}
	}
	return nil
}

// expectedAnchor is the teardown-recorded tree of one anchor plus the live
// anchor directory and owner record.
func expectedAnchor(d *derived, st AnchorState) Inventory {
	want := Inventory{".": st.Record, teardownAnchorOwner: st.OwnerRecord}
	for k, r := range d.Expected[st.Path] {
		want[k] = r
	}
	return want
}

func (e *Env) retained() ([]RetainedAnchor, error) {
	names, err := e.retainedAnchors()
	if err != nil {
		return nil, err
	}
	out := []RetainedAnchor{}
	for _, a := range names {
		inv, err := e.statInventory(a)
		if err != nil {
			return nil, fmt.Errorf("retained anchor %s: %w", a, err)
		}
		out = append(out, RetainedAnchor{Path: a, Paths: len(inv), InventorySHA256: digest(canonical(inv))})
	}
	return out, nil
}

// prepareState requires the operator's root 0700 stage and creates the root
// 0700 state directory.
func (e *Env) prepareState() error {
	stage, state := e.Teardown.Stage(), e.Teardown.StateDir()
	if err := e.noSymlinkAncestors(state); err != nil {
		return err
	}
	st, err := lstat(e.path(stage))
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != e.RootUID || st.Mode&0o077 != 0 {
		return errors.New("purge stage must be a root-owned 0700 directory")
	}
	if ok, err := exists(e.path(state)); err != nil {
		return err
	} else if !ok {
		if err = os.Mkdir(e.path(state), 0o700); err != nil {
			return err
		}
		if err = os.Chmod(e.path(state), 0o700); err != nil {
			return err
		}
		if err = syncDir(e.path(stage)); err != nil {
			return err
		}
	}
	st, err = lstat(e.path(state))
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != e.RootUID || st.Mode&0o7777 != 0o700 {
		return errors.New("purge state directory must be root-owned 0700")
	}
	return nil
}

func (e *Env) lock() (*os.File, error) {
	f, err := os.OpenFile(e.path(e.Teardown.StateDir()+"/"+lockName), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != e.RootUID || st.Mode&0o777 != 0o600 {
		f.Close()
		return nil, errors.New("unsafe purge lock")
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another purge run holds the lock")
	}
	return f, nil
}

// observe takes every live observation plan records and apply re-checks:
// host, mounts, the anchors and the retained anchors.
func (e *Env) observe(d *derived) (Identity, []AnchorState, map[string]Inventory, []RetainedAnchor, error) {
	id, err := e.checkHost()
	if err != nil {
		return id, nil, nil, nil, err
	}
	names, err := e.retainedAnchors()
	if err != nil {
		return id, nil, nil, nil, err
	}
	if err = e.checkMounts(names); err != nil {
		return id, nil, nil, nil, err
	}
	var states []AnchorState
	invs := map[string]Inventory{}
	for _, a := range d.Teardown.Anchors {
		st, inv, err := e.anchorState(a, d)
		if err != nil {
			return id, nil, nil, nil, err
		}
		states = append(states, st)
		invs[a] = inv
	}
	ret, err := e.retained()
	return id, states, invs, ret, err
}

// teardownState inventories the teardown's whole state directory, which the
// purge keeps as evidence. The records the purge read and the database dump
// must be the ones the teardown's receipt binds.
func (e *Env) teardownState(d *derived) (Inventory, error) {
	inv, err := e.inventory(e.Teardown.TeardownState())
	if err != nil {
		return nil, fmt.Errorf("teardown state: %w", err)
	}
	want := map[string]string{teardownManifest: d.Teardown.ManifestSHA256, teardownReceipt: d.Teardown.ReceiptSHA256,
		teardownSettledStep: d.Teardown.SettledSHA256, teardownLabStep: d.Teardown.LabStepSHA256, teardownDump: d.Teardown.DumpSHA256}
	for name, sha := range want {
		if r, ok := inv[name]; !ok || r.Kind != "file" || r.SHA256 != sha {
			return nil, fmt.Errorf("teardown state %s differs from the teardown's records", name)
		}
	}
	return inv, nil
}

// Plan verifies that the archive is exactly what the teardown recorded and
// writes the reviewed plan. It changes nothing in the archive. It is one-run:
// an existing plan, journal or receipt refuses.
func (e *Env) Plan(_ context.Context, o PlanOptions) (string, *Plan, error) {
	t := e.Teardown
	if t == nil {
		return "", nil, errors.New("no teardown bound")
	}
	if err := t.bind(); err != nil {
		return "", nil, err
	}
	if o.ManifestSHA256 != t.ManifestSHA256 {
		return "", nil, fmt.Errorf("manifest sha256 %q is not the reviewed teardown manifest %s", o.ManifestSHA256, t.ManifestSHA256)
	}
	if !reflect.DeepEqual(o.Anchors, AnchorsOf(t.Archive())) {
		return "", nil, fmt.Errorf("anchors %v are not the teardown report's %s", o.Anchors, strings.Join(AnchorsOf(t.Archive()), ","))
	}
	if err := e.prepareState(); err != nil {
		return "", nil, err
	}
	l, err := e.lock()
	if err != nil {
		return "", nil, err
	}
	defer l.Close()
	for _, n := range []string{planName, stepsDirName, receiptName} {
		if ok, err := exists(e.path(t.StateDir() + "/" + n)); err != nil || ok {
			return "", nil, errors.New("purge state already exists; this is a one-run tool")
		}
	}
	d, err := e.derive()
	if err != nil {
		return "", nil, err
	}
	id, states, invs, ret, err := e.observe(d)
	if err != nil {
		return "", nil, err
	}
	p := &Plan{Version: Version, Scope: scopeOf(t), Installation: t.Archive(), Hostname: id.Hostname, VMUUID: id.ProductUUID, PlanBootID: id.BootID,
		Teardown: d.Teardown, Secrets: Secrets(), KeptSecretLike: d.KeptSecretLike, KeptGuestData: d.KeptGuestData, Anchors: states,
		Before: map[string]Inventory{}, Retained: ret}
	if p.TeardownState, err = e.teardownState(d); err != nil {
		return "", nil, err
	}
	// The required lab files first: an absent one is named as such.
	if p.RequiredLabFiles, err = requiredLab(d, invs); err != nil {
		return "", nil, err
	}
	for _, st := range states {
		if err = compareAnchor(st.Path, invs[st.Path], expectedAnchor(d, st)); err != nil {
			return "", nil, err
		}
		p.Before[st.Path] = invs[st.Path]
	}
	// A lab copy removal is bound to the inode plan observed.
	for _, r := range d.Removals {
		if r.Target == d.Teardown.Anchors[3]+"/"+labFS {
			r.Record = p.Before[r.Anchor][anchorKey(r)]
		}
		p.Removals = append(p.Removals, r)
	}
	for _, r := range p.Removals {
		if err = e.checkHeld(r); err != nil {
			return "", nil, err
		}
	}
	if p.KeptSecretLike == nil {
		p.KeptSecretLike = []string{}
	}
	if p.KeptGuestData == nil {
		p.KeptGuestData = []string{}
	}
	if err = e.writeNew(t.StateDir()+"/"+planName, p); err != nil {
		return "", nil, err
	}
	_, r, err := e.readRecordFile(t.StateDir()+"/"+planName, 0o600, maxPurgeRecord)
	if err != nil {
		return "", nil, err
	}
	return r.SHA256, p, nil
}

// checkHeld refuses a removal whose inode some process holds open.
func (e *Env) checkHeld(r Removal) error {
	if e.Holders == nil {
		return errors.New("open-file scan unavailable")
	}
	pids, err := e.Holders(r.Record.Device, r.Record.Inode)
	if err != nil {
		return err
	}
	if len(pids) != 0 {
		return fmt.Errorf("refusing %s: held open by process(es) %v", r.Path, pids)
	}
	return nil
}

// requiredLab requires each of the binding's required lab files (m-d) in
// the live lab copy, on the data anchor's device and equal to the
// teardown's record (kind, owner, mode, size, sha256: derive admits only
// regular files there), and returns them
// as observed. Plan lists them; apply requires them unchanged before its
// first removal and after its last. None for the other bindings.
func requiredLab(d *derived, invs map[string]Inventory) ([]RequiredLabFile, error) {
	if len(d.Teardown.LabRequired) == 0 {
		return nil, nil
	}
	data := d.Teardown.Anchors[3]
	inv := invs[data]
	var out []RequiredLabFile
	for _, rel := range d.Teardown.LabRequired {
		key := labFS + "/" + rel
		want, ok := d.Expected[data][key]
		if !ok {
			return nil, fmt.Errorf("required lab file %s/%s is not in the teardown's records", data, key)
		}
		got, ok := inv[key]
		if !ok {
			return nil, fmt.Errorf("required lab file %s/%s is absent: stop before any removal", data, key)
		}
		if normal(got) != normal(want) || got.Device != inv["."].Device || got.Target != "" {
			return nil, fmt.Errorf("required lab file %s/%s differs from the teardown's record", data, key)
		}
		out = append(out, RequiredLabFile{Path: data + "/" + key, Record: got})
	}
	return out, nil
}
