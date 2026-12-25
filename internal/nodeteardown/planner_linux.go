//go:build linux

package nodeteardown

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

const (
	maxRecord      = 16384
	maxIdentity    = 1 << 20
	maxAgentBinary = 512 << 20
	maxConfigFile  = 16384
	maxTreeEntries = 16384
	maxTreeDepth   = 16
	maxListing     = 65536
)

var bootIDPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type planner struct {
	installation Install
	ctx          context.Context
	env          Environment
	fs           *fsys
	ip           serviceinstall.Plan
	layout       serviceinstall.TeardownLayout
	shape        string
	// records are the complete.json file records (J) by path.
	records      map[string]serviceinstall.InstallRecord
	completion   *serviceinstall.InstallCompletion
	objects      map[string]Object
	unattributed []Unattributed
	retained     []Retained
	units        []Unit
	cp           CP
	forwarding   bool
	mounts       []string
	bootID       string
	ownJournal   string
	// workload is the bound decision record's workload_teardown attestation
	// (enrolled shape), empty without one. The drain-verified workspace
	// rule checks it against the owners on disk (ownersRetained).
	workload string
	// Set only for private review of the still-blocked paired plan.
	blockedDigest string
	pairedOutput  *pairedOutputReview
	// Only the private ordinary review may compare the canonical file hash.
	ordinaryPlan [32]byte
}

// Build observes one installation and returns its teardown plan, or a typed
// *Refusal. It writes nothing.
func Build(ctx context.Context, env Environment, in Input) (Plan, error) {
	return buildWithLockedReview(ctx, env, in, nil)
}

// Only the private inventory preview observes the completed plan under
// the original DATA lock. Build and Apply never supply a review.
func buildWithLockedReview(ctx context.Context, env Environment, in Input, review lockedReview) (Plan, error) {
	return buildForReview(ctx, env, in, review, nil)
}

type lockedReview func(*planner, Host, func() bool) error

func buildForReview(ctx context.Context, env Environment, in Input, review, ordinary lockedReview) (Plan, error) {
	return buildReview(ctx, env, in, review, ordinary, false)
}

// The caller retains the original exclusive lock. This comparison cannot
// acquire a replacement descriptor or return an applicable plan.
func buildForOrdinaryPreApply(ctx context.Context, env Environment, in Input, ordinary lockedReview) (Plan, error) {
	return buildReview(ctx, env, in, nil, ordinary, true)
}

func buildReview(ctx context.Context, env Environment, in Input, review, ordinary lockedReview, preApply bool) (Plan, error) {
	var empty Plan
	if preApply && ((ordinary == nil) == (review == nil) || env.Lock != nil || env.heldData == nil) {
		return empty, errInventoryPreview
	}
	if ordinary != nil && (review != nil || !checkpointLive(ctx) || !preApply && (env.Lock == nil || env.heldData != nil) ||
		env.InventoryRequest != nil || env.InventoryRequestSHA256 != "" || in.ownJournal != "" || in.Decision == nil) {
		return empty, errInventoryPreview
	}
	ip := in.InstallPlan
	if serviceinstall.ValidatePlan(ip) != nil {
		return empty, &Refusal{Reason: RefusalInvalidInstallPlan}
	}
	if env.Root == "" || env.Facts == nil || env.FilesystemUUID == nil || env.Units == nil {
		return empty, &Refusal{Reason: RefusalObservationFailed}
	}
	fs, err := openFS(env.Root, env.RootUID)
	if err != nil {
		return empty, &Refusal{Reason: RefusalObservationFailed}
	}
	defer fs.close()
	p := &planner{ctx: ctx, env: env, fs: fs, ip: ip, layout: serviceinstall.TeardownLayoutOf(ip), objects: map[string]Object{}, ownJournal: in.ownJournal}
	fs.owned = map[string]uint32{p.layout.State: env.ServiceUID}
	data := p.layout.DataDir
	if preApply && !p.installationLockHeld(nil) {
		return empty, errInventoryPreview
	}
	dataStat, dataUUID, err := observeData(env, fs, data)
	if err != nil {
		return empty, &Refusal{Reason: RefusalUnsafeDataDirectory, Path: data}
	}
	if dataStat.Mode&unix.S_IFMT != unix.S_IFDIR || dataStat.Uid != env.RootUID || dataStat.Mode&07777 != 0700 {
		return empty, &Refusal{Reason: RefusalUnsafeDataDirectory, Path: data}
	}
	if env.Lock != nil {
		lock, err := env.Lock(data)
		if err != nil {
			return empty, &Refusal{Reason: RefusalInstallerLockBusy, Path: data}
		}
		defer lock.Close()
		p.env.heldData, _ = lock.(*os.File)
	}
	if preApply && !p.installationLockHeld(nil) {
		return empty, errInventoryPreview
	}
	facts, err := env.Facts(ctx, ip)
	if err != nil || !bootIDPattern.MatchString(facts.BootID) || facts.Hostname == "" || len(facts.Hostname) > 253 {
		return empty, &Refusal{Reason: RefusalObservationFailed, Path: "host"}
	}
	host := Host{MachineIDHash: facts.MachineIDHash, BootID: facts.BootID, Hostname: facts.Hostname, DataDir: data, DataDevice: uint64(dataStat.Dev), DataInode: dataStat.Ino, MountID: facts.MountID, FilesystemUUID: dataUUID}
	// The install plan's snapshot may be of an earlier boot: its mount ID
	// (P3 of the R8 drill) and its DATA device number (INS-43) count only in
	// that boot.
	if err = hostRefusal(installer.CompareDataIdentity(ip.Snapshot.DataIdentity(), host.dataIdentity())); err != nil {
		return empty, err
	}
	if preApply && !p.installationLockMatches(host) {
		return empty, errInventoryPreview
	}
	p.bootID = facts.BootID
	install, err := p.readJournal()
	if err != nil {
		return empty, err
	}
	install.InstallPlanFileSHA256 = in.InstallPlanFileSHA256
	p.installation = install
	if env.Mounts != nil {
		if p.mounts, err = env.Mounts(); err != nil {
			return empty, &Refusal{Reason: RefusalObservationFailed, Path: "mounts"}
		}
	}
	p.forwarding = ip.Forwarding != nil
	p.classifyDirectories()
	p.classifyFiles()
	p.classifyEnableLinks()
	if err = p.classifyUnits(); err != nil {
		return empty, err
	}
	p.classifyExtraPaths()
	p.classifyContent(p.layout.State)
	if p.forwarding {
		p.classifyContent(p.layout.NetworkJournal)
	}
	p.classifyEnrollment()
	if p.cp, err = bindDecision(p.cp, host, ip.Digest, in.Decision, in.DecisionSHA256); err != nil {
		return empty, err
	}
	if in.Decision != nil && p.cp.Binding == BindingDecisionRecord {
		p.workload = in.Decision.WorkloadTeardown
	}
	p.classifyKernel()
	p.classifyWorkspace()
	p.retained = append(p.retained, Retained{Object: "account:shapebox:61002", Reason: "pre-provisioned account; the installer only verifies it (Q3)"})
	if ip.RebootRecovery != nil {
		p.retained = append(p.retained, Retained{Object: ip.Config.RebootRecovery.StateDirectory, Reason: "pre-provisioned reboot-recovery state directory (not installer-created)"})
	}
	plan := Plan{Version: PlanVersion, Kind: PlanKind, Scope: PlanScope, Host: host, Install: install, CP: p.cp, Units: p.units, Retained: p.retained}
	for _, o := range p.objects {
		if o.Identity != nil && o.Disposition == DispositionArchive {
			base := o.Path
			if o.ArchivedWith != "" {
				base = o.ArchivedWith
			}
			o.Identity.Stamp, err = fs.stamp(base, o.Identity.Device)
			if err != nil {
				return empty, &Refusal{Reason: RefusalObservationFailed, Path: o.Path}
			}
		}
		plan.Objects = append(plan.Objects, o)
	}
	sort.Slice(plan.Objects, func(i, j int) bool { return plan.Objects[i].Path < plan.Objects[j].Path })
	plan.Actions = p.actions()
	plan.Unattributed = dedupe(p.unattributed)
	if plan.Unattributed == nil {
		plan.Unattributed = []Unattributed{}
	}
	sort.Slice(plan.Retained, func(i, j int) bool { return plan.Retained[i].Object < plan.Retained[j].Object })
	plan.Applicable = len(plan.Unattributed) == 0
	if plan.checkRetention() != nil {
		return empty, &Refusal{Reason: RefusalRetentionViolation}
	}
	plan.Digest = plan.digest()
	if ordinary != nil {
		// The ordinary comparator requires an already attributable workspace.
		// Never return this plan, even when the comparison succeeds.
		if !plan.Applicable || p.shape != ShapeComplete || p.env.heldData == nil ||
			p.cp.Binding != BindingDecisionRecord || p.cp.Enrollment != EnrollmentEnrolled ||
			p.workload != WorkloadTeardownCompleted || !checkpointLive(ctx) {
			return empty, errInventoryPreview
		}
		raw, err := Encode(plan)
		if err != nil {
			return empty, errInventoryPreview
		}
		p.ordinaryPlan = sha256.Sum256(raw)
		locked := p.env
		locked.Lock = nil
		checked, valid := false, false
		revalidate := func() bool {
			if checked || !checkpointLive(ctx) {
				valid = false
				return false
			}
			checked = true
			next, err := Build(ctx, locked, in)
			valid = err == nil && next.Applicable && next.Digest == plan.Digest && checkpointLive(ctx)
			return valid
		}
		if ordinary(p, host, revalidate) != nil || !valid || !checkpointLive(ctx) || preApply && !p.installationLockMatches(host) {
			return empty, errInventoryPreview
		}
		return empty, nil
	}
	if review != nil {
		if plan.Applicable || p.env.heldData == nil || p.shape != ShapeComplete || p.env.InventoryRequest != nil {
			return empty, errInventoryPreview
		}
		// The workspace reader does not cover installed files, enrollment
		// or unrelated blockers. Rebuild under the same DATA lock to catch
		// drift while the preview waits for its authority refresh.
		revalidate := func() bool {
			locked := p.env
			locked.Lock = nil
			next, err := Build(ctx, locked, in)
			return err == nil && !next.Applicable && next.Digest == plan.Digest
		}
		p.blockedDigest = plan.Digest
		p.pairedOutput = &pairedOutputReview{}
		defer p.pairedOutput.close()
		if err := review(p, host, revalidate); err != nil {
			return empty, err
		}
	}
	return plan, nil
}

func dedupe(in []Unattributed) []Unattributed {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Object != in[j].Object {
			return in[i].Object < in[j].Object
		}
		return in[i].Reason < in[j].Reason
	})
	var out []Unattributed
	for i, u := range in {
		if i > 0 && u == in[i-1] {
			continue
		}
		out = append(out, u)
	}
	return out
}

func (p *planner) refuse(object, reason, kind string) {
	p.unattributed = append(p.unattributed, Unattributed{Object: object, Reason: reason, Type: kind})
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// readJournal reads DATA/service-install. Anything but the two records the
// installer writes refuses the whole plan.
func (p *planner) readJournal() (Install, error) {
	var in Install
	data := p.layout.DataDir
	if o, err := p.fs.lookup(filepath.Join(data, "service-upgrade")); err == nil {
		o.close()
		return in, &Refusal{Reason: RefusalUpgradeJournal, Path: filepath.Join(data, "service-upgrade")}
	} else if !errors.Is(err, errAbsent) {
		return in, &Refusal{Reason: RefusalUpgradeJournal, Path: filepath.Join(data, "service-upgrade")}
	}
	journal := p.layout.Journal
	o, err := p.fs.lookup(journal)
	if errors.Is(err, errAbsent) {
		return in, &Refusal{Reason: RefusalNoInstallation, Path: journal}
	}
	tampered := &Refusal{Reason: RefusalJournalTampered, Path: journal}
	if err != nil {
		return in, tampered
	}
	defer o.close()
	if o.st.Mode&unix.S_IFMT != unix.S_IFDIR || o.st.Uid != p.env.RootUID || o.st.Mode&07777 != 0700 {
		return in, tampered
	}
	names, err := o.names(8)
	if err != nil {
		return in, tampered
	}
	switch strings.Join(names, ",") {
	case "intent.json":
		in.Shape = ShapeIntentOnly
	case "complete.json,intent.json":
		in.Shape = ShapeComplete
	default:
		return in, tampered
	}
	p.shape = in.Shape
	read := func(name string) ([]byte, error) {
		r, err := p.fs.lookup(filepath.Join(journal, name))
		if err != nil {
			return nil, err
		}
		defer r.close()
		if r.st.Mode&unix.S_IFMT != unix.S_IFREG || r.st.Uid != p.env.RootUID || r.st.Mode&07777 != 0600 || r.st.Nlink != 1 {
			return nil, errors.New("unsafe record")
		}
		return r.readAll(1 << 20)
	}
	intent, err := read("intent.json")
	if err != nil {
		return in, &Refusal{Reason: RefusalJournalTampered, Path: filepath.Join(journal, "intent.json")}
	}
	if err = serviceinstall.DecodeInstallIntent(p.ip, intent); err != nil {
		if errors.Is(err, serviceinstall.ErrTeardownPlanMismatch) {
			return in, &Refusal{Reason: RefusalInstallPlanMismatch, Path: filepath.Join(journal, "intent.json")}
		}
		return in, &Refusal{Reason: RefusalJournalTampered, Path: filepath.Join(journal, "intent.json")}
	}
	in.PlanDigest = p.ip.Digest
	in.IntentSHA256 = sum(intent)
	if in.Shape == ShapeComplete {
		b, err := read("complete.json")
		if err != nil {
			return in, &Refusal{Reason: RefusalJournalTampered, Path: filepath.Join(journal, "complete.json")}
		}
		done, err := serviceinstall.DecodeInstallCompletion(p.ip, b)
		if err != nil {
			if errors.Is(err, serviceinstall.ErrTeardownPlanMismatch) {
				return in, &Refusal{Reason: RefusalInstallPlanMismatch, Path: filepath.Join(journal, "complete.json")}
			}
			return in, &Refusal{Reason: RefusalJournalTampered, Path: filepath.Join(journal, "complete.json")}
		}
		in.CompleteSHA256 = sum(b)
		p.completion = &done
		p.records = map[string]serviceinstall.InstallRecord{}
		for _, r := range done.Files {
			p.records[r.Path] = r
		}
	}
	p.objects[journal] = Object{Path: journal, Class: ClassJournal, Evidence: "install journal (" + in.Shape + "), bound to the install plan digest", State: "present", Disposition: DispositionArchive, Identity: identityOf(o.st)}
	return in, nil
}

// recordMatches compares a live identity with a complete.json record.
func (p *planner) recordMatches(st unix.Stat_t, r serviceinstall.InstallRecord) bool {
	return p.fs.deviceMatches(r.Path, r.Stamp, r.Device, uint64(st.Dev)) && st.Ino == r.Inode && st.Uid == r.UID && st.Gid == r.GID && st.Mode&07777 == r.Mode
}

// archivedWith names the top-level archived object that carries path.
func (p *planner) archivedWith(path string) string {
	for _, top := range []string{serviceinstall.TeardownConfigRoot, serviceinstall.TeardownReleaseRoot} {
		if path == top || strings.HasPrefix(path, top+"/") {
			return top
		}
	}
	return path
}

func (p *planner) classifyDirectories() {
	for _, d := range p.layout.Directories {
		o, err := p.fs.lookup(d.Path)
		if err != nil {
			p.missing(d.Path, err)
			continue
		}
		id := identityOf(o.st)
		kind := o.kind()
		o.close()
		if kind != "directory" {
			p.refuse(d.Path, unsafeReason(kind), kind)
			continue
		}
		uid, gid := p.env.RootUID, p.env.RootGID
		if d.UID != 0 {
			uid, gid = p.env.ServiceUID, p.env.ServiceGID
		}
		class, evidence := ClassPlan, "plan path set: directory Apply creates after its intent"
		ok := id.UID == uid && id.GID == gid && id.Mode == d.Mode
		if p.completion != nil && (d.Path == p.completion.State.Path || d.Path == p.completion.MountTarget.Path) {
			r := p.completion.State
			if d.Path == p.completion.MountTarget.Path {
				r = p.completion.MountTarget
			}
			class, evidence = ClassJournal, "complete.json directory record"
			ok = ok && p.fs.deviceMatches(d.Path, r.Stamp, r.Device, id.Device) && id.Inode == r.Inode
		}
		if !ok {
			p.refuse(d.Path, ReasonIdentityMismatch, kind)
			continue
		}
		p.objects[d.Path] = Object{Path: d.Path, Class: class, Evidence: evidence, State: "present", Disposition: DispositionArchive, ArchivedWith: p.archivedWithTop(d.Path), Identity: id}
	}
	p.checkChildren()
}

func (p *planner) archivedWithTop(path string) string {
	if top := p.archivedWith(path); top != path {
		return top
	}
	return ""
}

func unsafeReason(kind string) string {
	if kind == "symlink" {
		return ReasonSymlink
	}
	return ReasonNonRegular
}

// missing records a planned object that is absent (not_created on the
// intent-only shape; a recorded object missing on the complete shape) or
// whose ancestor is unsafe.
func (p *planner) missing(path string, err error) {
	if !errors.Is(err, errAbsent) {
		p.refuse(path, ReasonUnsafeAncestor, "")
		return
	}
	_, recorded := p.records[path]
	if p.completion != nil && (recorded || path == p.completion.State.Path || path == p.completion.MountTarget.Path) {
		p.refuse(path, ReasonRecordedObjectMissing, "")
		return
	}
	p.objects[path] = Object{Path: path, Class: ClassPlan, Evidence: "plan path set: absent, apply stopped before it", State: "not_created", Disposition: DispositionNone}
}

// checkChildren refuses any entry of an installer directory that the plan's
// path set does not name.
func (p *planner) checkChildren() {
	allowed := map[string]map[string]bool{}
	for _, d := range p.layout.Directories {
		if d.Path != p.layout.State {
			allowed[d.Path] = map[string]bool{}
		}
	}
	add := func(path string) {
		if names, ok := allowed[filepath.Dir(path)]; ok {
			names[filepath.Base(path)] = true
		}
	}
	for _, d := range p.layout.Directories {
		add(d.Path)
	}
	for _, f := range p.layout.Files {
		add(f.Path)
	}
	dirs := make([]string, 0, len(allowed))
	for d := range allowed {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		obj, ok := p.objects[dir]
		if !ok || obj.State != "present" {
			continue
		}
		o, err := p.fs.lookup(dir)
		if err != nil {
			p.refuse(dir, ReasonUnsafeAncestor, "")
			continue
		}
		names, err := o.names(maxListing)
		o.close()
		if err != nil {
			p.refuse(dir, ReasonContentBound, "directory")
			continue
		}
		for _, n := range names {
			if !allowed[dir][n] {
				p.refuse(filepath.Join(dir, n), ReasonUnplannedPath, "")
			}
		}
	}
}

func (p *planner) classifyFiles() {
	for _, f := range p.layout.Files {
		var o *observed
		var err error
		if f.Secret {
			// A secret is never opened, only fstatat'd.
			var st unix.Stat_t
			if st, err = p.fs.stat(f.Path); err == nil {
				o = &observed{st: st, fd: -1, parent: -1}
			}
		} else {
			o, err = p.fs.lookup(f.Path)
		}
		if err != nil {
			p.missing(f.Path, err)
			continue
		}
		id := identityOf(o.st)
		kind := o.kind()
		if kind != "file" {
			o.close()
			p.refuse(f.Path, unsafeReason(kind), kind)
			continue
		}
		if id.Links != 1 {
			o.close()
			p.refuse(f.Path, ReasonHardLink, kind)
			continue
		}
		if id.UID != p.env.RootUID || id.GID != p.env.RootGID || id.Mode != f.Mode {
			o.close()
			p.refuse(f.Path, ReasonIdentityMismatch, kind)
			continue
		}
		obj := Object{Path: f.Path, State: "present", Disposition: DispositionArchive, ArchivedWith: p.archivedWithTop(f.Path), Secret: f.Secret, Identity: id}
		if r, ok := p.records[f.Path]; ok {
			if !p.recordMatches(o.st, r) {
				o.close()
				p.refuse(f.Path, ReasonIdentityMismatch, kind)
				continue
			}
			obj.Class, obj.Evidence = ClassJournal, "complete.json file record"
			if f.Secret {
				obj.Evidence = "complete.json file record; secret attributed by identity alone (recorded without hash)"
			}
			if r.SHA256 != "" {
				got, err := o.sha256(limitFor(f.Path))
				if err != nil || got != r.SHA256 {
					o.close()
					p.refuse(f.Path, ReasonContentMismatch, kind)
					continue
				}
				id.SHA256 = got
			}
			o.close()
			p.objects[f.Path] = obj
			continue
		}
		obj.Class = ClassPlan
		if f.Secret {
			// Never read: attributed by path, regular root-owned 0600 file and inode.
			o.close()
			obj.Evidence = "plan path set; secret attributed by identity alone (never read or hashed)"
			p.objects[f.Path] = obj
			continue
		}
		want := f.SHA256
		if f.Derived {
			want = p.deriveHash(f.Path)
			if want == "" {
				o.close()
				p.refuse(f.Path, ReasonDerivedSourceMissing, kind)
				continue
			}
		}
		got, err := o.sha256(limitFor(f.Path))
		o.close()
		if err != nil || got != want {
			p.refuse(f.Path, ReasonContentMismatch, kind)
			continue
		}
		id.SHA256 = got
		obj.Evidence = "plan path set; bytes equal the plan-derived bytes"
		if f.Derived {
			obj.Evidence = "plan path set; bytes equal those derived from the pinned source"
		}
		p.objects[f.Path] = obj
	}
}

func limitFor(path string) int64 {
	if strings.HasSuffix(path, "/node-agent") {
		return maxAgentBinary
	}
	return 1 << 20
}

// deriveHash re-derives node.json or preflight.json from its pinned source.
// It returns "" when the source is unavailable or changed.
func (p *planner) deriveHash(path string) string {
	pin, ok := serviceinstall.TeardownSourcePin(p.ip, path)
	if !ok {
		return ""
	}
	o, err := p.fs.lookup(pin.Path)
	if err != nil {
		return ""
	}
	defer o.close()
	if o.st.Mode&unix.S_IFMT != unix.S_IFREG || o.st.Uid != p.env.RootUID || o.st.Mode&0022 != 0 {
		return ""
	}
	src, err := o.readAll(maxConfigFile)
	if err != nil {
		return ""
	}
	b, err := serviceinstall.DeriveTeardownFile(p.ip, path, src)
	if err != nil {
		return ""
	}
	return sum(b)
}

func (p *planner) classifyEnableLinks() {
	planned := map[string]bool{serviceinstall.NodeUnitName: true, serviceinstall.HelperUnitName: true}
	for _, unit := range []string{serviceinstall.HelperUnitName, serviceinstall.NodeUnitName, serviceinstall.NetworkUnitName} {
		path := serviceinstall.TeardownWantsDir + "/" + unit
		o, err := p.fs.lookup(path)
		if errors.Is(err, errAbsent) {
			continue
		}
		if err != nil {
			p.refuse(path, ReasonUnsafeAncestor, "")
			continue
		}
		id := identityOf(o.st)
		target, terr := o.linkTarget()
		o.close()
		id.Target = target
		if terr != nil || id.UID != p.env.RootUID || target != serviceinstall.TeardownUnitDir+"/"+unit {
			p.refuse(path, ReasonForeignEnableLink, id.Type)
			continue
		}
		if !planned[unit] || !p.layout.EnableLinks {
			p.refuse(path, ReasonUnplannedEnableLink, id.Type)
			continue
		}
		p.objects[path] = Object{Path: path, Class: ClassPlan, Evidence: "plan enables the unit; systemctl enable link to the installed unit path (never journaled)", State: "present", Disposition: DispositionArchive, Identity: id}
	}
}

func (p *planner) classifyUnits() error {
	planned := map[string]bool{}
	for _, u := range p.layout.Units {
		planned[u] = true
	}
	for _, name := range []string{serviceinstall.HelperUnitName, serviceinstall.NetworkUnitName, serviceinstall.NodeUnitName} {
		s, err := p.env.Units(p.ctx, name)
		if err != nil {
			return &Refusal{Reason: RefusalUnitStateUnavailable, Path: name}
		}
		u := Unit{Name: name, Planned: planned[name], LoadState: s.LoadState, FragmentPath: s.FragmentPath, DropInPaths: s.DropInPaths, UnitFileState: s.UnitFileState}
		p.units = append(p.units, u)
		object := "unit:" + name
		if s.DropInPaths != "" {
			p.refuse(object, ReasonForeignDropIn, "unit")
		}
		if planned[name] {
			if s.LoadState != "not-found" && s.FragmentPath != serviceinstall.TeardownUnitDir+"/"+name {
				p.refuse(object, ReasonForeignUnit, "unit")
			}
		} else if s.LoadState != "not-found" || s.FragmentPath != "" || s.UnitFileState != "" {
			p.refuse(object, ReasonForeignUnit, "unit")
		}
		dropin := serviceinstall.TeardownUnitDir + "/" + name + ".d"
		if o, err := p.fs.lookup(dropin); err == nil {
			p.refuse(dropin, ReasonForeignDropIn, o.kind())
			o.close()
		} else if !errors.Is(err, errAbsent) {
			p.refuse(dropin, ReasonUnsafeAncestor, "")
		}
		if !planned[name] {
			path := serviceinstall.TeardownUnitDir + "/" + name
			if o, err := p.fs.lookup(path); err == nil {
				p.refuse(path, ReasonUnplannedPath, o.kind())
				o.close()
			}
		}
	}
	sort.Slice(p.units, func(i, j int) bool { return p.units[i].Name < p.units[j].Name })
	return nil
}

// classifyExtraPaths refuses installation-like paths outside the plan:
// legacy installer paths, unknown DATA/service-* directories and anchors of
// other teardown tools (so this planner never continues an old tool's run).
func (p *planner) classifyExtraPaths() {
	data := p.layout.DataDir
	for _, path := range []string{filepath.Join(data, "install-journal"), filepath.Join(data, "node-agent"), "/opt/shapebox-node", "/etc/shapebox-node"} {
		if o, err := p.fs.lookup(path); err == nil {
			p.refuse(path, ReasonLegacyInstallationPath, o.kind())
			o.close()
		} else if !errors.Is(err, errAbsent) {
			p.refuse(path, ReasonUnsafeAncestor, "")
		}
	}
	if o, err := p.fs.lookup(serviceinstall.TeardownRuntimeDir); err == nil {
		kind := o.kind()
		id := identityOf(o.st)
		o.close()
		if kind != "directory" {
			p.refuse(serviceinstall.TeardownRuntimeDir, unsafeReason(kind), kind)
		} else {
			p.objects[serviceinstall.TeardownRuntimeDir] = Object{Path: serviceinstall.TeardownRuntimeDir, Class: ClassPlan, Evidence: "systemd RuntimeDirectory of the planned helper unit; removed by the unit stop", State: "present", Disposition: DispositionStop, Identity: id}
		}
	} else if !errors.Is(err, errAbsent) {
		p.refuse(serviceinstall.TeardownRuntimeDir, ReasonUnsafeAncestor, "")
	}
	known := map[string]bool{"service-install": true, "service-agent": true}
	if p.forwarding {
		known["service-network"] = true
	}
	for _, dir := range append(systemArchiveRoots(), data) {
		o, err := p.fs.lookup(dir)
		if err != nil {
			if !errors.Is(err, errAbsent) {
				p.refuse(dir, ReasonUnsafeAncestor, "")
			}
			continue
		}
		names, err := o.names(maxListing)
		o.close()
		if err != nil {
			p.refuse(dir, ReasonContentBound, "directory")
			continue
		}
		for _, n := range names {
			path := filepath.Join(dir, n)
			switch {
			case foreignAnchor(n, dir == data):
				p.refuse(path, ReasonForeignAnchor, "")
			case dir == data && n == JournalDirName:
				if !p.onlyOwnJournal(path) {
					p.refuse(path, ReasonTeardownJournalPresent, "")
				}
			case dir == data && strings.HasPrefix(n, "service-") && !known[n]:
				p.refuse(path, ReasonUnplannedPath, "")
			}
		}
	}
}

// onlyOwnJournal: Apply re-derives the plan after a crash that left only its
// own uncommitted journal (<sha>.creating, holding at most plan.json and
// steps/). That journal did not exist when the plan was made, so it is not
// an object of the plan.
func (p *planner) onlyOwnJournal(path string) bool {
	if p.ownJournal == "" {
		return false
	}
	o, err := p.fs.lookup(path)
	if err != nil {
		return false
	}
	names, err := o.names(2)
	o.close()
	if err != nil || len(names) > 1 || (len(names) == 1 && names[0] != p.ownJournal+".creating") {
		return false
	}
	return true
}

// classifyContent records the content of a D directory (service-agent or
// service-network) for the receipt. The directory is archived by one rename;
// its content is never hashed (it holds the node key) and never followed.
func (p *planner) classifyContent(dir string) {
	obj, ok := p.objects[dir]
	if dir == p.layout.NetworkJournal {
		o, err := p.fs.lookup(dir)
		if errors.Is(err, errAbsent) {
			return
		}
		if err != nil {
			p.refuse(dir, ReasonUnsafeAncestor, "")
			return
		}
		id := identityOf(o.st)
		kind := o.kind()
		o.close()
		if kind != "directory" {
			p.refuse(dir, unsafeReason(kind), kind)
			return
		}
		if id.UID != p.env.RootUID || id.Mode != 0700 {
			p.refuse(dir, ReasonIdentityMismatch, kind)
			return
		}
		obj = Object{Path: dir, Class: ClassPlan, Evidence: "planned forwarding transaction journal (directory archived whole; content D)", State: "present", Disposition: DispositionArchive, Identity: id}
		p.objects[dir] = obj
		ok = true
	}
	if !ok || obj.State != "present" {
		return
	}
	for _, m := range p.mounts {
		if m == dir || strings.HasPrefix(m, dir+"/") {
			p.refuse(m, ReasonContentMount, "mount")
		}
	}
	fd, err := p.fs.openDir(dir)
	if err != nil {
		p.refuse(dir, ReasonUnsafeAncestor, "")
		return
	}
	defer unix.Close(fd)
	count := 0
	var walk func(fd int, rel string, dev uint64, depth int) bool
	walk = func(fd int, rel string, dev uint64, depth int) bool {
		if depth > maxTreeDepth || p.ctx.Err() != nil {
			p.refuse(filepath.Join(dir, rel), ReasonContentBound, "")
			return false
		}
		names, err := dirNames(fd, maxTreeEntries)
		if err != nil {
			p.refuse(filepath.Join(dir, rel), ReasonContentBound, "")
			return false
		}
		for _, n := range names {
			count++
			if count > maxTreeEntries {
				p.refuse(dir, ReasonContentBound, "")
				return false
			}
			child := filepath.Join(rel, n)
			path := filepath.Join(dir, child)
			var st unix.Stat_t
			if unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
				p.refuse(path, ReasonContentBound, "")
				continue
			}
			id := identityOf(st)
			entry := Object{Path: path, Class: ClassDirectory, Evidence: "content of " + dir + " (service-written; never followed or hashed)", State: "present", Disposition: DispositionArchive, ArchivedWith: dir, Identity: id}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFLNK:
				buf := make([]byte, 4097)
				if ln, err := unix.Readlinkat(fd, n, buf); err == nil && ln <= 4096 {
					id.Target = string(buf[:ln])
				}
				p.objects[path] = entry
			case unix.S_IFREG:
				p.objects[path] = entry
			case unix.S_IFDIR:
				if uint64(st.Dev) != dev {
					p.refuse(path, ReasonContentMount, "directory")
					continue
				}
				p.objects[path] = entry
				sub, err := unix.Openat(fd, n, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					p.refuse(path, ReasonContentBound, "directory")
					continue
				}
				var now unix.Stat_t
				if unix.Fstat(sub, &now) != nil || now.Ino != st.Ino || now.Dev != st.Dev {
					unix.Close(sub)
					p.refuse(path, ReasonContentBound, "directory")
					continue
				}
				ok := walk(sub, child, dev, depth+1)
				unix.Close(sub)
				if !ok {
					return false
				}
			default:
				p.refuse(path, ReasonContentSpecial, id.Type)
			}
		}
		return true
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		p.refuse(dir, ReasonContentBound, "")
		return
	}
	walk(fd, "", uint64(st.Dev), 0)
	if dir == p.layout.NetworkJournal {
		p.classifyForwarding()
	}
}

// classifyForwarding plans the same-boot rollback of the owned forwarding
// transaction (§3.4 step 4, Constraint 4). Only the two shapes the product
// command accepts are planned; any other current-boot state is refused.
func (p *planner) classifyForwarding() {
	root := p.layout.NetworkJournal
	fd, err := p.fs.openDir(root)
	if err != nil {
		return
	}
	names, err := dirNames(fd, 65)
	unix.Close(fd)
	if err != nil || len(names) > 64 {
		p.refuse(root, ReasonForwardingOutside, "")
		return
	}
	for _, n := range names {
		if !bootIDPattern.MatchString(n) {
			p.refuse(filepath.Join(root, n), ReasonForwardingOutside, "")
			return
		}
	}
	p.objects["forwarding:"+root] = Object{Path: "forwarding:" + root, Class: ClassPlan, Evidence: "no current-boot forwarding transaction", State: "not_created", Disposition: DispositionNone}
	for _, n := range names {
		if n != p.bootID {
			continue
		}
		dir := filepath.Join(root, n)
		sub, err := p.fs.openDir(dir)
		if err != nil {
			p.refuse(dir, ReasonForwardingOutside, "")
			return
		}
		entries, err := dirNames(sub, 8)
		unix.Close(sub)
		if err != nil {
			p.refuse(dir, ReasonForwardingOutside, "")
			return
		}
		switch strings.Join(entries, ",") {
		case "complete.json,intent.json":
			p.objects["forwarding:"+root] = Object{Path: "forwarding:" + root, Class: ClassPlan, Evidence: "current-boot forwarding transaction complete; rolled back through the product command", State: "present", Disposition: DispositionRollback}
		case "complete.json,intent.json,rollback.json,rolled-back.json":
			p.objects["forwarding:"+root] = Object{Path: "forwarding:" + root, Class: ClassPlan, Evidence: "current-boot forwarding transaction already rolled back", State: "present", Disposition: DispositionNone}
		default:
			p.refuse(dir, ReasonForwardingOutside, "")
		}
	}
}

// classifyEnrollment tells the enrolled and never-enrolled shapes apart by
// the node identity the agent writes (§3.6). Only node_id is taken from it;
// the key in the same file is never kept or published.
func (p *planner) classifyEnrollment() {
	p.cp = CP{Enrollment: EnrollmentNeverEnrolled, RequiredStep: "enrollment_ticket_cancel", Binding: BindingUnbound}
	state, ok := p.objects[p.layout.State]
	if !ok || state.State != "present" {
		return
	}
	path := filepath.Join(p.layout.State, "identity.json")
	o, err := p.fs.lookup(path)
	if errors.Is(err, errAbsent) {
		p.markRevocation()
		return
	}
	unreadable := func() {
		p.cp = CP{Enrollment: EnrollmentUnknown, RequiredStep: "operator_review", Binding: BindingUnbound}
		p.refuse(path, ReasonNodeIdentityUnreadable, "")
	}
	if err != nil {
		unreadable()
		return
	}
	defer o.close()
	if o.st.Mode&unix.S_IFMT != unix.S_IFREG || o.st.Nlink != 1 || o.st.Uid != p.env.ServiceUID {
		unreadable()
		return
	}
	b, err := o.readAll(maxIdentity)
	if err != nil {
		unreadable()
		return
	}
	var identity struct {
		NodeID string `json:"node_id"`
	}
	if json.Unmarshal(b, &identity) != nil {
		unreadable()
		return
	}
	for i := range b {
		b[i] = 0
	}
	switch {
	case identity.NodeID == "":
	case nodeID.MatchString(identity.NodeID):
		p.cp = CP{Enrollment: EnrollmentEnrolled, NodeID: identity.NodeID, RequiredStep: "typed_workload_teardown_then_decision_record", Binding: BindingUnbound}
	default:
		unreadable()
		return
	}
	p.markRevocation()
}

func (p *planner) markRevocation() {
	if o, err := p.fs.lookup(filepath.Join(p.layout.State, "revoked.json")); err == nil {
		o.close()
		p.cp.Revoked = true
	}
}

// classifyKernel lists kernel objects of the helper. Pinned-identity (K)
// attribution is slice T4, so every one is unattributed here; the names are
// matched only to refuse, never to act.
func (p *planner) classifyKernel() {
	if p.env.NetnsDir != "" {
		if fd, err := p.fs.openDir(p.env.NetnsDir); err == nil {
			names, err := dirNames(fd, maxListing)
			unix.Close(fd)
			if err != nil {
				p.refuse(p.env.NetnsDir, ReasonContentBound, "")
			}
			for _, n := range names {
				if strings.HasPrefix(n, "ac-") {
					p.refuse("netns:"+n, ReasonKernelObject, "netns")
				}
			}
		}
	}
	if p.env.CgroupRoot == "" {
		return
	}
	fd, err := p.fs.openDir(p.env.CgroupRoot)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	names, err := dirNames(fd, maxListing)
	if err != nil {
		p.refuse(p.env.CgroupRoot, ReasonContentBound, "")
		return
	}
	for _, n := range names {
		var st unix.Stat_t
		if unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		switch n {
		case "supervisor":
		case "smoke", "persistent":
			sub, err := unix.Openat(fd, n, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				p.refuse(p.env.CgroupRoot+"/"+n, ReasonContentBound, "cgroup")
				continue
			}
			children, err := dirNames(sub, maxListing)
			for _, c := range children {
				var cst unix.Stat_t
				if unix.Fstatat(sub, c, &cst, unix.AT_SYMLINK_NOFOLLOW) == nil && cst.Mode&unix.S_IFMT == unix.S_IFDIR {
					p.refuse("cgroup:"+n+"/"+c, ReasonKernelObject, "cgroup")
				}
			}
			unix.Close(sub)
			if err != nil {
				p.refuse(p.env.CgroupRoot+"/"+n, ReasonContentBound, "cgroup")
			}
		default:
			p.refuse("cgroup:"+n, ReasonUnplannedCgroup, "cgroup")
		}
	}
}

// actions orders the apply steps (§3.4); Apply (T3) executes them in order.
func (p *planner) actions() []Action {
	var out []Action
	add := func(kind, object, class, disposition string, id *Identity) {
		out = append(out, Action{Step: len(out) + 1, Kind: kind, Object: object, Class: class, Disposition: disposition, Identity: id})
	}
	present := func(path string) (Object, bool) {
		o, ok := p.objects[path]
		return o, ok && o.State == "present"
	}
	units := map[string]bool{}
	for _, u := range p.units {
		units[u.Name] = u.Planned && u.LoadState != "not-found"
	}
	for _, name := range []string{serviceinstall.NodeUnitName, serviceinstall.HelperUnitName} {
		if units[name] {
			add(ActionUnitStop, "unit:"+name, ClassPlan, DispositionStop, nil)
		}
	}
	// A failed install leaves a unit failed or in restart back-off: stop
	// cancels the back-off, reset-failed clears the failed state (§3.4.4).
	for _, name := range []string{serviceinstall.NodeUnitName, serviceinstall.HelperUnitName} {
		if units[name] {
			add(ActionResetFailed, "unit:"+name, ClassPlan, DispositionStop, nil)
		}
	}
	// The helper's delegated cgroup subtree must be unpopulated and its
	// RuntimeDirectory gone before anything else happens.
	add(ActionVerifyStopped, "cgroup:"+serviceinstall.HelperUnitName, ClassPlan, DispositionStop, nil)
	if o, ok := present("forwarding:" + p.layout.NetworkJournal); ok && o.Disposition == DispositionRollback {
		add(ActionForwardingRollback, "forwarding:"+p.layout.NetworkJournal, ClassPlan, DispositionRollback, nil)
	}
	if units[serviceinstall.NetworkUnitName] {
		add(ActionUnitStopOneshot, "unit:"+serviceinstall.NetworkUnitName, ClassPlan, DispositionStop, nil)
		add(ActionResetFailed, "unit:"+serviceinstall.NetworkUnitName, ClassPlan, DispositionStop, nil)
	}
	var archive []string
	for path, o := range p.objects {
		if o.State == "present" && o.Disposition == DispositionArchive && o.ArchivedWith == "" && o.Class != ClassDirectory && path != p.layout.Journal {
			archive = append(archive, path)
		}
	}
	sort.Strings(archive)
	for _, path := range archive {
		o := p.objects[path]
		add(ActionArchive, path, o.Class, DispositionArchive, o.Identity)
	}
	if o, ok := present(p.layout.Journal); ok {
		// Last, so an interrupted teardown still blocks a fresh install.
		add(ActionArchive, p.layout.Journal, o.Class, DispositionArchive, o.Identity)
	}
	if len(archive) > 0 {
		add(ActionDaemonReload, "systemd", "", DispositionNone, nil)
	}
	return out
}
