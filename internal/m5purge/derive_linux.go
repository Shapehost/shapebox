//go:build linux

package m5purge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

// teardownStep is the teardown's step journal record (internal/m3teardown
// apply.go stepRecord).
type teardownStep struct {
	ManifestSHA256 string          `json:"manifest_sha256"`
	Step           string          `json:"step"`
	Detail         json.RawMessage `json:"detail,omitempty"`
}

// labNormal is r4's lab inventory record without its inode identity
// (internal/m3teardown m5_apply.go labNormal): the lab archive digest is
// digest(canonical(map[path]labNormal)) over the copy, which r4 required to
// equal the settled lab filesystem less the paths verified in place.
type labNormal struct {
	Kind   string `json:"kind"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

func normal(r Record) labNormal { return labNormal{r.Kind, r.UID, r.GID, r.Mode, r.Size, r.SHA256} }

// labDigest is r4's labInventoryDigest of an inventory (skip already applied).
func labDigest(inv Inventory) string {
	out := map[string]labNormal{}
	for k, r := range inv {
		out[k] = normal(r)
	}
	return digest(canonical(out))
}

// derived is everything computed from the teardown's records and the static
// tables: identical at plan and at apply.
type derived struct {
	Teardown       TeardownBinding
	Removals       []Removal
	KeptSecretLike []string
	KeptGuestData  []string
	// Expected archive trees keyed by anchor, with paths relative to the
	// anchor ("<target name>" and "<target name>/<rel>"). Renamed trees
	// carry r4's full records; the lab copy (below labFS) carries the
	// settled records with Device and Inode zero (compared normalized). The
	// anchor root and its owner record are live observations added at plan.
	Expected map[string]Inventory
	Owner    []byte
}

func (e *Env) teardownPath(name string) string { return e.Teardown.TeardownState() + "/" + name }

// readTeardown reads one teardown record (root 0600, bounded).
func (e *Env) readTeardown(name string) ([]byte, Record, error) {
	return e.readRecordFile(e.teardownPath(name), 0o600, maxTeardownRecord)
}

func (e *Env) readTeardownStep(name, step, manifestSHA string) (json.RawMessage, string, error) {
	b, r, err := e.readTeardown(name)
	if err != nil {
		return nil, "", fmt.Errorf("teardown step record %s: %w", name, err)
	}
	var s teardownStep
	if err = decodeStrict(b, &s); err != nil {
		return nil, "", fmt.Errorf("teardown step record %s: %w", name, err)
	}
	if s.ManifestSHA256 != manifestSHA || s.Step != step {
		return nil, "", fmt.Errorf("teardown step record %s is bound to another manifest or step", name)
	}
	return s.Detail, r.SHA256, nil
}

func (e *Env) ownerOK(owners []Owner, r Record, cp TeardownBinding) (Owner, bool) {
	runtime := func(id uint32) bool {
		return id >= m3teardown.RuntimeUIDBase && id < m3teardown.RuntimeUIDBase+m3teardown.RuntimeUIDCount
	}
	for _, o := range owners {
		ok := false
		switch o {
		case OwnerRoot:
			ok = r.UID == e.RootUID && r.GID == e.RootGID
		case OwnerCP:
			ok = r.UID == cp.ControlPlaneUID && r.GID == cp.ControlPlaneGID
		case OwnerNode:
			ok = r.UID == m3teardown.NodeUID && r.GID == m3teardown.NodeGID
		case OwnerHelper:
			ok = r.UID == e.RootUID && r.GID == m3teardown.NodeGID
		case OwnerJail:
			ok = runtime(r.UID) && runtime(r.GID)
		}
		if ok {
			return o, true
		}
	}
	return "", false
}

// tree is one archived tree the class table is applied to.
type tree struct {
	at  ArchivedTarget
	inv Inventory
}

// derive binds the teardown's receipt, manifest and step records to the
// bound Teardown and to each other, rebuilds every archived tree's recorded
// inventory, and selects the removals: recorded regular files that exactly
// one Secrets entry names, owner-only (or read-only where the class admits
// it), with an expected owner.
func (e *Env) derive() (*derived, error) {
	t := e.Teardown
	if t == nil {
		return nil, errors.New("no teardown bound")
	}
	if err := t.bind(); err != nil {
		return nil, err
	}
	mb, mr, err := e.readTeardown(teardownManifest)
	if err != nil {
		return nil, fmt.Errorf("teardown manifest: %w", err)
	}
	if mr.SHA256 != t.ManifestSHA256 {
		return nil, fmt.Errorf("teardown manifest %s differs from the reviewed %s", mr.SHA256, t.ManifestSHA256)
	}
	var m m3teardown.Manifest
	if err = decodeStrict(mb, &m); err != nil {
		return nil, fmt.Errorf("teardown manifest: %w", err)
	}
	rb, rr, err := e.readTeardown(teardownReceipt)
	if err != nil {
		return nil, fmt.Errorf("teardown receipt (the teardown has not completed?): %w", err)
	}
	if rr.SHA256 != t.ReceiptSHA256 {
		return nil, fmt.Errorf("teardown receipt %s differs from the reviewed %s", rr.SHA256, t.ReceiptSHA256)
	}
	var rc m3teardown.Receipt
	if err = decodeStrict(rb, &rc); err != nil {
		return nil, fmt.Errorf("teardown receipt: %w", err)
	}
	name := t.Archive()
	if m.Version != teardownVersion || m.Installation != name || m.Hostname != m3teardown.Hostname || m.VMUUID != m3teardown.VMUUID || m.M5 == nil {
		return nil, fmt.Errorf("teardown manifest is not the %s r4 manifest (installation %q)", name, m.Installation)
	}
	if (m.M5.Abandon == nil) != (t.Abandon == "") || (m.M5.Abandon != nil && m.M5.Abandon.Name != t.Abandon) {
		return nil, fmt.Errorf("teardown manifest abandon binding differs from %s", t.Name)
	}
	if rc.Version != teardownVersion || rc.Scope != teardownScope || rc.Installation != name || rc.VMUUID != m3teardown.VMUUID || rc.ManifestSHA256 != mr.SHA256 {
		return nil, fmt.Errorf("teardown receipt is not bound to the reviewed %s manifest (installation %q)", name, rc.Installation)
	}
	if !rc.ServicesAbsent || !rc.InstallPathsAbsent || !rc.ListenerAbsent || len(rc.AccountsRemoved) != 3 || rc.M5 == nil ||
		!rc.M5.ImageRemoved || rc.M5.SecretPurge != teardownSecretPurge {
		return nil, errors.New("teardown receipt does not record a completed r4 teardown")
	}
	// The lab filesystem's shape: unmounted, detached and copied (every
	// binding without Loss), or the accept-loss route's exact record (Loss).
	if err = checkLossShape(t, &m, &rc); err != nil {
		return nil, err
	}
	if (rc.M5.Abandon == nil) != (t.Abandon == "") || (rc.M5.Abandon != nil && rc.M5.Abandon.Name != t.Abandon) {
		return nil, errors.New("teardown receipt abandon binding differs")
	}
	if rc.InstallJournalSHA256 != m.Journal.SHA256 || rc.InstallJournalSHA256 != t.JournalSHA256 {
		return nil, errors.New("teardown install journal binding differs")
	}
	if rc.DatabaseDump.SHA256 != t.DumpSHA256 || rc.DatabaseDump.Path != e.teardownPath(teardownDump) {
		return nil, errors.New("teardown database dump binding differs")
	}
	if rc.Database != m.Database || rc.CPAccount != m.CPAccount {
		return nil, errors.New("teardown receipt and manifest differ")
	}
	tb := TeardownBinding{Name: t.Name, Abandon: t.Abandon, StateDir: t.TeardownState(), ManifestSHA256: mr.SHA256, ReceiptSHA256: rr.SHA256,
		InstallJournalSHA256: rc.InstallJournalSHA256, DumpSHA256: rc.DatabaseDump.SHA256, Database: m.Database,
		ControlPlaneUID: m.CPAccount.UID, ControlPlaneGID: m.CPAccount.GID}
	if m.CPAccount.Name != m3teardown.CPUser || m.CPAccount.UID < 100 || m.CPAccount.UID > 999 || m.CPAccount.GID < 100 || m.CPAccount.GID > 999 {
		return nil, errors.New("teardown control-plane account is not a system account")
	}

	// The settled lab filesystem (06) and the lab archive record (09a).
	settledRaw, settledSHA, err := e.readTeardownStep(teardownSettledStep, teardownStepSettled, mr.SHA256)
	if err != nil {
		return nil, err
	}
	settled := map[string]Inventory{}
	if err = decodeStrict(settledRaw, &settled); err != nil {
		return nil, fmt.Errorf("teardown settled record: %w", err)
	}
	labRaw, labSHA, err := e.readTeardownStep(teardownLabStep, teardownStepLab, mr.SHA256)
	if err != nil {
		return nil, err
	}
	var la m3teardown.LabArchive
	if err = decodeStrict(labRaw, &la); err != nil {
		return nil, fmt.Errorf("teardown lab archive record: %w", err)
	}
	if !bytes.Equal(canonical(la), canonical(rc.M5.LabArchive)) {
		return nil, errors.New("teardown lab archive record differs from the receipt")
	}
	dataAnchor := AnchorsOf(name)[3]
	tb.SettledSHA256, tb.LabStepSHA256 = settledSHA, labSHA
	var labWant Inventory
	if t.Loss != nil {
		// Accept-loss: 06 settled no tree (the lab filesystem was never
		// mounted), and 09a is exactly the not-archived record of the
		// manifest's image, statement and decision digest.
		if len(settled) != 0 {
			return nil, errors.New("teardown settled record holds a tree on the accept-loss route")
		}
		l := m.M5.Cold.Loss
		want := m3teardown.LabArchive{NotArchived: l.Image, NotArchivedWhy: l.NotArchived, LossDecisionSHA256: l.DecisionSHA256, VerifiedInPlace: map[string]string{}}
		if !bytes.Equal(canonical(la), canonical(want)) || la.VerifiedInPlace == nil {
			return nil, errors.New("teardown lab archive record is not the accept-loss route's not-archived record")
		}
		tb.LabNotArchived, tb.LossDecisionSHA256, tb.LabSkipped = la.NotArchived, la.LossDecisionSHA256, map[string]string{}
	} else {
		if labWant, err = deriveLabCopy(t, settled, la, &tb); err != nil {
			return nil, err
		}
	}

	// The renamed trees.
	spec := m3teardown.Allowlist()
	if len(m.Entries) != len(spec) || len(rc.Archived) != len(spec) {
		return nil, errors.New("teardown allowlist differs")
	}
	d := &derived{Expected: map[string]Inventory{}}
	anchors := AnchorsOf(name)
	needed := map[string]bool{}
	var trees []tree
	present := 0
	for i, en := range m.Entries {
		ar := rc.Archived[i]
		if en.EntrySpec != spec[i] || ar.Source != en.Source || ar.Target != en.Target || ar.Present != en.Present || en.Present != (en.Inventory != nil) {
			return nil, fmt.Errorf("teardown entry %d differs from the allowlist", i)
		}
		at := ArchivedTarget{Index: i, Source: en.Source, Target: en.Target, Mutation: string(en.Mutation), Present: en.Present}
		if !en.Present {
			if !en.Optional || ar.InventorySHA256 != "" {
				return nil, fmt.Errorf("teardown entry %d is absent but not optional", i)
			}
			tb.Archived = append(tb.Archived, at)
			continue
		}
		// r4's M5 entries are all renamed as planned (no settled or
		// forwarding mutation: those trees are on the lab filesystem).
		if at.Mutation != "exact" && at.Mutation != "sshd_fragment_removed" {
			return nil, fmt.Errorf("teardown entry %d has mutation %s; r4's M5 allowlist renames every entry as planned", i, at.Mutation)
		}
		want := en.Inventory
		at.InventorySHA256, at.Paths = inventoryDigest(want), len(want)
		if at.InventorySHA256 != ar.InventorySHA256 {
			return nil, fmt.Errorf("teardown receipt inventory differs from its records for %s", en.Target)
		}
		if t.Archived[en.Target] != at.InventorySHA256 {
			return nil, fmt.Errorf("archived inventory of %s differs from the teardown report", en.Target)
		}
		present++
		anchor := filepath.Dir(en.Target)
		if !contains(anchors[:3], anchor) {
			return nil, fmt.Errorf("archive target outside the %s anchors: %s", name, en.Target)
		}
		needed[anchor] = true
		trees = append(trees, tree{at, want})
		tb.Archived = append(tb.Archived, at)
		if d.Expected[anchor] == nil {
			d.Expected[anchor] = Inventory{}
		}
		for rel, r := range want {
			key := filepath.Base(en.Target)
			if rel != "." {
				key += "/" + rel
			}
			d.Expected[anchor][key] = r
		}
	}
	if present != len(t.Archived) {
		return nil, errors.New("teardown report binds a different set of archive targets")
	}
	// The lab copy, last. The accept-loss route has none: the data anchor
	// holds its owner record only.
	needed[dataAnchor] = true
	d.Expected[dataAnchor] = Inventory{}
	if t.Loss == nil {
		labAt := ArchivedTarget{Index: len(m.Entries), Source: m3teardown.RuntimeRoot, Target: la.Target, Mutation: "lab_fs_copied", Present: true, Copy: true,
			InventorySHA256: la.InventorySHA256, Paths: len(labWant)}
		tb.Archived = append(tb.Archived, labAt)
		trees = append(trees, tree{labAt, labWant})
		for rel, r := range labWant {
			key := labFS
			if rel != "." {
				key += "/" + rel
			}
			d.Expected[dataAnchor][key] = r
		}
	}
	if !reflect.DeepEqual(rc.Anchors, anchors) || len(needed) != len(anchors) {
		return nil, fmt.Errorf("teardown receipt anchors %v differ from %v", rc.Anchors, anchors)
	}
	tb.Anchors = anchors
	d.Teardown = tb

	// Removals: walk the recorded inventories in archive order.
	matched := map[int]bool{}
	secrets := Secrets()
	for _, tr := range trees {
		source := tr.at.Source
		if tr.at.Copy {
			source = LabSource
		}
		rels := make([]string, 0, len(tr.inv))
		for rel := range tr.inv {
			rels = append(rels, rel)
		}
		sort.Strings(rels)
		for _, rel := range rels {
			r := tr.inv[rel]
			var hit []int
			for si, s := range secrets {
				if s.Source == source && rel != "." && s.match(rel) {
					hit = append(hit, si)
				}
			}
			p := tr.at.Target + "/" + rel
			if len(hit) == 0 {
				switch {
				case r.Kind == "file" && rel != "." && tr.at.Copy && keptGuestData.MatchString(rel):
					d.KeptGuestData = append(d.KeptGuestData, p)
				case r.Kind == "file" && rel != "." && secretLikeFile(rel):
					d.KeptSecretLike = append(d.KeptSecretLike, p)
				}
				continue
			}
			if len(hit) > 1 {
				return nil, fmt.Errorf("ambiguous secret classification for %s", p)
			}
			s := secrets[hit[0]]
			owner, ok := e.ownerOK(s.Owners, r, tb)
			modeOK := r.Mode&0o077 == 0 || (s.ReadOnlyOK && r.Mode == 0o444)
			if r.Kind != "file" || !hexPin.MatchString(r.SHA256) || !modeOK || !ok {
				return nil, fmt.Errorf("recorded secret %s is not an owner-only file of %v (%s %d:%d %o)", p, s.Owners, r.Kind, r.UID, r.GID, r.Mode)
			}
			matched[hit[0]] = true
			d.Removals = append(d.Removals, Removal{Index: len(d.Removals), Class: s.Class, Source: source, Anchor: filepath.Dir(tr.at.Target), Target: tr.at.Target, Rel: rel, Path: p, Owner: owner, Record: r})
		}
	}
	for si, s := range secrets {
		if s.Required && !matched[si] && (t.Loss == nil || s.Source != LabSource) {
			return nil, fmt.Errorf("required secret %s/%s is not in the recorded inventory", s.Source, s.Rel)
		}
	}
	if len(d.Removals) == 0 {
		return nil, errors.New("no recorded secret to remove")
	}
	sort.Strings(d.KeptSecretLike)
	sort.Strings(d.KeptGuestData)
	if x := t.Exact; x != nil {
		if err := exactRemovals(d.Removals, x.Removals); err != nil {
			return nil, err
		}
		if len(d.KeptSecretLike) != len(x.KeptSecretLike) || (len(x.KeptSecretLike) != 0 && !reflect.DeepEqual(d.KeptSecretLike, x.KeptSecretLike)) {
			return nil, fmt.Errorf("kept secret-like names %v differ from the reviewed exact binding %v", d.KeptSecretLike, x.KeptSecretLike)
		}
	}
	d.Owner = append(canonical(map[string]string{"archive_id": name, "manifest_sha256": mr.SHA256}), '\n')
	return d, nil
}

// exactRemovals requires the derived removal set to be exactly the reviewed
// one, path by path and class by class.
func exactRemovals(got []Removal, want map[string]string) error {
	seen := map[string]bool{}
	for _, r := range got {
		c, ok := want[r.Path]
		if !ok {
			return fmt.Errorf("removal %s (%s) is not in the reviewed exact binding", r.Path, r.Class)
		}
		if c != r.Class || seen[r.Path] {
			return fmt.Errorf("removal %s is class %s, the reviewed exact binding has %s", r.Path, r.Class, c)
		}
		seen[r.Path] = true
	}
	for p := range want {
		if !seen[p] {
			return fmt.Errorf("reviewed exact removal %s is not derived from the teardown's records", p)
		}
	}
	return nil
}

// deriveLabCopy binds the settled lab filesystem (06) and the lab archive
// record (09a) of a teardown that copied its lab filesystem, and returns
// the copy's expected inventory (settled records less the images verified
// in place, without inode identity).
func deriveLabCopy(t *Teardown, settled map[string]Inventory, la m3teardown.LabArchive, tb *TeardownBinding) (Inventory, error) {
	labInv, ok := settled[m3teardown.RuntimeRoot]
	if !ok || len(settled) != 1 {
		return nil, fmt.Errorf("teardown settled record is not exactly the lab filesystem %s", m3teardown.RuntimeRoot)
	}
	if la.Target != AnchorsOf(t.Archive())[3]+"/"+labFS || la.InventorySHA256 != t.LabArchive.SHA256 || la.Files != t.LabArchive.Files || la.Dirs != t.LabArchive.Dirs || la.Bytes != t.LabArchive.Bytes {
		return nil, errors.New("teardown lab archive differs from the teardown report")
	}
	// What r4 verified in place and never copied: each a settled file with
	// that digest, only the pinned candidate images and (abandon) the
	// abandoned owner's guest images.
	if len(la.VerifiedInPlace) == 0 {
		return nil, errors.New("teardown lab archive records no verified-in-place images")
	}
	cand := "linux-images/" + t.Install.M5.CandidateName + "/"
	tb.LabSkipped = map[string]string{}
	for k, v := range la.VerifiedInPlace {
		r, ok := labInv[k]
		base := filepath.Base(k)
		img := (strings.HasPrefix(k, cand) && (base == "root.ext4" || base == "data.ext4")) ||
			(t.Abandon != "" && strings.HasPrefix(k, t.Install.M5.Abandon.Quarantine+"/fleet/"+t.Install.M5.Abandon.Owner+"/") && (base == "root.ext4" || base == "data.ext4" || base == "memory.bin")) ||
			k == launchMemory(t)
		if !ok || r.Kind != "file" || r.SHA256 != v || !hexPin.MatchString(v) || !img {
			return nil, fmt.Errorf("teardown lab archive verified-in-place path is not a settled guest or candidate image: %s", k)
		}
		tb.LabSkipped[k] = v
	}
	for _, sp := range la.SpecialNotCopied {
		if _, ok := labInv[sp.Path]; ok || t.Abandon == "" {
			return nil, fmt.Errorf("teardown lab archive special file %s is inconsistent", sp.Path)
		}
		tb.LabSpecials = append(tb.LabSpecials, sp.Path)
	}
	if x := t.Exact; x != nil {
		if !reflect.DeepEqual(la.VerifiedInPlace, x.VerifiedInPlace) {
			return nil, errors.New("teardown lab archive verified-in-place images differ from the reviewed exact binding")
		}
		if len(la.SpecialNotCopied) != len(x.SpecialFiles) || (len(x.SpecialFiles) != 0 && !reflect.DeepEqual(la.SpecialNotCopied, x.SpecialFiles)) {
			return nil, errors.New("teardown lab archive special files differ from the reviewed exact binding")
		}
	}
	labWant := Inventory{}
	files, dirs, size := 0, 0, int64(0)
	for k, r := range labInv {
		if _, skip := tb.LabSkipped[k]; skip {
			continue
		}
		if r.Kind != "file" && r.Kind != "dir" {
			return nil, fmt.Errorf("settled lab path is neither a file nor a directory: %s", k)
		}
		r.Device, r.Inode, r.Target = 0, 0, ""
		labWant[k] = r
		switch {
		case k == ".":
		case r.Kind == "dir":
			dirs++
		default:
			files++
			size += r.Size
		}
	}
	if labDigest(labWant) != t.LabArchive.SHA256 || files != la.Files || dirs != la.Dirs || size != la.Bytes {
		return nil, errors.New("the settled lab filesystem less the verified-in-place images does not derive the receipt's lab archive")
	}
	// The required lab files (m-d): each a regular file of the copy as
	// r4's records give it, so plan and apply can require it live.
	if x := t.Exact; x != nil {
		for _, rel := range x.RequiredLabFiles {
			if r, ok := labWant[rel]; !ok || r.Kind != "file" {
				return nil, fmt.Errorf("required lab file %s/%s/%s is not a regular file in the teardown's settled record", AnchorsOf(t.Archive())[3], labFS, rel)
			}
			tb.LabRequired = append(tb.LabRequired, rel)
		}
	}
	return labWant, nil
}

// launchMemory is the transition launch's target jail memory copy (r4
// m5_abandon_transition.go targetPayload "checkpoint-memory.bin"), which r4
// verifies in place below the quarantine and never copies; "" when the
// abandon shape has no transition launch.
func launchMemory(t *Teardown) string {
	a := t.Install.M5.Abandon
	if a == nil || a.Launch == nil {
		return ""
	}
	op := a.Launch.Op
	return a.Quarantine + "/fleet/" + a.Owner + "/persistent-disks/" + op + "/jails/firecracker/" + op + "/root/checkpoint-memory.bin"
}

// checkLossShape requires the receipt's lab filesystem record to be the
// bound shape: without Loss, unmounted, detached and archived with nothing
// recorded as not archived; with Loss, exactly the accept-loss route's
// record (nothing unmounted or detached, the bound image not archived under
// the bound decision, the manifest's cold binding equal to the receipt's,
// the accepted boot, the helper close, where /run/sshd was re-created and
// the unrelated services r4 recorded as started).
func checkLossShape(t *Teardown, m *m3teardown.Manifest, rc *m3teardown.Receipt) error {
	r := rc.M5
	l := t.Loss
	if l == nil {
		if !r.Unmounted || !r.LoopDetached || r.LabArchive.NotArchived != "" || r.LabArchive.LossDecisionSHA256 != "" ||
			(m.M5.Cold != nil && m.M5.Cold.Loss != nil) || (r.Cold != nil && r.Cold.Loss != nil) {
			return errors.New("teardown receipt does not record an unmounted, detached and archived lab filesystem")
		}
		return nil
	}
	mc, rcold := m.M5.Cold, r.Cold
	if mc == nil || mc.Loss == nil || rcold == nil || rcold.Loss == nil || !bytes.Equal(canonical(mc), canonical(rcold)) {
		return errors.New("teardown receipt cold binding is not the manifest's accept-loss binding")
	}
	if r.Unmounted || r.LoopDetached || !r.ImageRemoved {
		return errors.New("teardown receipt lab flags are not the accept-loss route's (lab_fs_unmounted and loop_detached false, image_removed true)")
	}
	if mc.Loss.Image != l.Image || mc.Loss.DecisionSHA256 != l.DecisionSHA256 || r.LabArchive.NotArchived != l.Image ||
		r.LabArchive.LossDecisionSHA256 != l.DecisionSHA256 || r.LabArchive.NotArchivedWhy != mc.Loss.NotArchived || mc.Loss.NotArchived == "" {
		return errors.New("teardown receipt accept-loss record differs from the reviewed binding")
	}
	if rc.BootID != l.BootID || mc.BootID != l.BootID || r.HelperClose != l.HelperClose || !sameList(r.RunSSHDRecreated, l.RunSSHDRecreated) ||
		!sameList(rc.RunningServicesAdded, l.RunningServicesAdded) {
		return errors.New("teardown receipt boot, helper close, /run/sshd or unrelated services record differs from the reviewed accept-loss binding")
	}
	return nil
}

// sameList: equal element by element, in order (nil and empty alike).
func sameList(a, b []string) bool {
	return len(a) == len(b) && (len(a) == 0 || reflect.DeepEqual(a, b))
}
