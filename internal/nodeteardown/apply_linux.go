//go:build linux

package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/hostpath"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Slice T3 (design §3.4): apply a reviewed plan to a drained installation.
//
// Order: verify the plan file SHA-256, the hostname confirmation and the CP
// decision binding; take the installer lock; re-observe the host; re-derive
// the plan and require byte equality (fresh run) or resume from the step
// journal (a re-run with the same SHA-256). Each action is
// steps/NNN-<kind>.intent.json → act → steps/NNN-<kind>.result.json, both
// exclusive and fsynced. Objects are archived by renameat2(RENAME_NOREPLACE)
// into one root-only anchor per archive root (DATA, /etc, /opt, /var/lib);
// nothing is unlinked, and nothing outside the plan is touched. Secrets are
// re-checked by identity (fstatat) only, and D directories move by one
// rename without any name inside them being opened.

const maxStepRecord = 1 << 16

// fsync is unix.Fsync; tests record which objects are synced.
var fsync = unix.Fsync

type stepRecord struct {
	Version    int       `json:"version"`
	PlanSHA256 string    `json:"plan_sha256"`
	Step       int       `json:"step"`
	Kind       string    `json:"kind"`
	Object     string    `json:"object"`
	Phase      string    `json:"phase"`
	Outcome    string    `json:"outcome,omitempty"`
	ArchivedTo string    `json:"archived_to,omitempty"`
	Identity   *Identity `json:"identity,omitempty"`
}

type anchorOwner struct {
	Version    int    `json:"version"`
	Kind       string `json:"kind"`
	PlanSHA256 string `json:"plan_sha256"`
	Root       string `json:"root"`
}

type applier struct {
	ctx     context.Context
	env     Environment
	fs      *fsys
	config  *os.File // held through receipt publication, even after rename
	plan    Plan
	ip      serviceinstall.Plan
	sha     string
	layout  serviceinstall.TeardownLayout
	journal string // DATA/service-teardown/<sha>
	results map[int]stepRecord
	anchors map[string]Anchor
	// moved maps an archived object's old path to its anchor path.
	moved   map[string]string
	objects map[string]Object
}

func refused(reason, path string) error { return &Refusal{Reason: reason, Path: path} }

// lockTeardownUnitDirectory locks only the shared systemd unit directory.
// The caller owns the returned descriptor until receipt publication.
func lockTeardownUnitDirectory(fs *fsys) (int, error) {
	units, err := fs.openDir(serviceinstall.TeardownUnitDir)
	if err != nil {
		return -1, refused(RefusalObservationFailed, serviceinstall.TeardownUnitDir)
	}
	if err := unix.Flock(units, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(units)
		return -1, refused(RefusalInstallerLockBusy, serviceinstall.TeardownUnitDir)
	}
	return units, nil
}

// A partial installation may have stopped before creating configuration.
// On resume a completed rename also leaves no live directory. Verify that
// post-state by identity only, without opening any retained files.
func (a *applier) lockConfiguration(resume bool) error {
	const path = serviceinstall.TeardownConfigRoot
	fd, err := a.fs.openDir(path)
	if errors.Is(err, errAbsent) {
		if a.objects[path].State == "not_created" {
			return nil
		}
		if resume {
			for _, act := range a.plan.Actions {
				if act.Kind == ActionArchive && act.Object == path && a.observeArchive(act) == observedPost {
					return nil
				}
			}
			return refused(RefusalRecoveryRequired, path)
		}
		return refused(RefusalPlanChanged, path)
	}
	if err != nil {
		return refused(RefusalObservationFailed, path)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return refused(RefusalInstallerLockBusy, path)
	}
	var held unix.Stat_t
	named, err := a.fs.stat(path)
	if err != nil || unix.Fstat(fd, &held) != nil || held.Dev != named.Dev || held.Ino != named.Ino {
		unix.Close(fd)
		return refused(RefusalRecoveryRequired, path)
	}
	a.config = os.NewFile(uintptr(fd), path)
	return nil
}

// openApplyPreflight validates the selected plan and acquires DATA. The
// caller owns both the filesystem and lock. A comparison needs no writers.
func openApplyPreflight(ctx context.Context, env Environment, in ApplyInput, comparison bool) (*applier, io.Closer, error) {
	if !hexDigest.MatchString(in.PlanSHA256) || FileSHA256(in.PlanBytes) != in.PlanSHA256 {
		return nil, nil, refused(RefusalPlanSHA256Mismatch, "")
	}
	plan, err := Decode(in.PlanBytes)
	if err != nil {
		return nil, nil, refused(RefusalInvalidPlan, "")
	}
	if !plan.Applicable {
		return nil, nil, refused(RefusalPlanNotApplicable, "")
	}
	if plan.CP.Binding == BindingUnbound || plan.CP.DecisionSHA256 == "" {
		return nil, nil, refused(RefusalCPUnbound, "")
	}
	// T3 accepts only the lab drill: production use (Q4, decided 2026-12-05,
	// U3) is a later code slice. A plan must carry the lab-drill decision binding and report cp_unverified.
	if plan.CP.Use != UseLabDrill || plan.CP.Verification != VerificationCPUnverified {
		return nil, nil, refused(RefusalDecisionProductionUse, "")
	}
	if in.Confirm == "" || in.Confirm != plan.Host.Hostname {
		return nil, nil, refused(RefusalConfirmMismatch, "")
	}
	if in.DecisionSHA256 != plan.CP.DecisionSHA256 || in.InstallPlanFileSHA256 != plan.Install.InstallPlanFileSHA256 || in.InstallPlan.Digest != plan.Install.PlanDigest {
		return nil, nil, refused(RefusalInputMismatch, "")
	}
	if serviceinstall.ValidatePlan(in.InstallPlan) != nil {
		return nil, nil, refused(RefusalInvalidInstallPlan, "")
	}
	if env.Root == "" || env.Facts == nil || env.FilesystemUUID == nil || env.Units == nil || env.Lock == nil ||
		!comparison && (env.Systemctl == nil || env.RecoverForwarding == nil && hasAction(plan, ActionForwardingRollback)) {
		return nil, nil, refused(RefusalApplySeamMissing, "")
	}
	layout := serviceinstall.TeardownLayoutOf(in.InstallPlan)
	if layout.DataDir != plan.Host.DataDir {
		return nil, nil, refused(RefusalInputMismatch, "data_dir")
	}
	fs, err := openFS(env.Root, env.RootUID)
	if err != nil {
		return nil, nil, refused(RefusalObservationFailed, "")
	}
	fs.owned = map[string]uint32{layout.State: env.ServiceUID}
	lock, err := env.Lock(layout.DataDir)
	if err != nil || lock == nil {
		fs.close()
		return nil, nil, refused(RefusalInstallerLockBusy, layout.DataDir)
	}
	a := &applier{ctx: ctx, env: env, fs: fs, plan: plan, ip: in.InstallPlan, sha: in.PlanSHA256, layout: layout, results: map[int]stepRecord{}, anchors: map[string]Anchor{}, moved: map[string]string{}, objects: map[string]Object{}}
	a.journal = filepath.Join(layout.DataDir, JournalDirName, in.PlanSHA256)
	for _, o := range plan.Objects {
		a.objects[o.Path] = o
	}
	return a, lock, nil
}

func (a *applier) observeApplyState() (journalStatus, error) {
	if err := a.checkHost(); err != nil {
		return 0, err
	}
	return a.journalState()
}

// Apply runs one teardown-apply. It returns a typed *Refusal on every
// refusal; a refusal before the journal exists changed nothing.
func Apply(ctx context.Context, env Environment, in ApplyInput) (ApplyResult, error) {
	var res ApplyResult
	a, lock, err := openApplyPreflight(ctx, env, in, false)
	if err != nil {
		return res, err
	}
	defer a.fs.close()
	defer lock.Close()
	plan, fs := a.plan, a.fs
	state, err := a.observeApplyState()
	if err != nil {
		return res, err
	}
	if state == journalCommitted {
		// A completed receipt remains independently verifiable. No work
		// may resume on the strength of the saved request and graph alone.
		if err = a.checkJournalPlan(in.PlanBytes); err != nil {
			return res, err
		}
		if r, ok, err := a.readReceipt(); err != nil {
			return res, err
		} else if ok {
			report := verifyReceipt(ctx, env, fs, r)
			if report.Status != StatusVerified {
				return res, refused(RefusalRecoveryRequired, strings.Join(report.Problems, ","))
			}
			res.Status, res.Receipt, res.ReceiptPath = StatusAlreadyApplied, &r, filepath.Join(a.journal, "receipt.json")
			return res, nil
		}
	}
	// Version 1 records inventory use in the workspace evidence. It
	// cannot bind the signed export or revalidate its two approvals.
	// Check the reviewed plan even when a retry omitted the request.
	if path, ok := plan.inventoryEvidencePath(); ok {
		return res, refused(RefusalInventoryAuthorityRequired, path)
	}
	// Installations with different DATA roots share the systemd directory.
	// Serialize writers after DATA, before re-derivation or resume, through
	// receipt publication. Checks and completed receipts remain read-only.
	if !in.Check {
		units, err := lockTeardownUnitDirectory(fs)
		if err != nil {
			return res, err
		}
		defer unix.Close(units)
		if err := a.lockConfiguration(state == journalCommitted); err != nil {
			return res, err
		}
		if a.config != nil {
			defer a.config.Close()
		}
	}
	if state != journalCommitted {
		// Fresh run (or a crash before the journal was committed): the
		// plan re-derived now must be byte-identical to the reviewed one.
		// An empty journal root or this plan's own uncommitted journal did
		// not exist at plan time and is not an object of the plan.
		rederive := in.Input
		rederive.ownJournal = in.PlanSHA256
		quiet := env
		quiet.Lock = nil // already held
		quiet.heldData, _ = lock.(*os.File)
		again, err := Build(ctx, quiet, rederive)
		if err != nil {
			return res, err
		}
		b, err := Encode(again)
		if err != nil || !bytes.Equal(b, in.PlanBytes) {
			return res, refused(RefusalPlanChanged, "")
		}
		if err = a.precheckAll(); err != nil {
			return res, err
		}
		if in.Check {
			res.Status = StatusChecked
			return res, nil
		}
		if err = a.commitJournal(in.PlanBytes, state); err != nil {
			return res, err
		}
	} else {
		if err = a.loadResults(); err != nil {
			return res, err
		}
		if err = a.precheckAll(); err != nil {
			return res, err
		}
		if in.Check {
			res.Status = StatusChecked
			return res, nil
		}
	}
	for _, action := range plan.Actions {
		if err = a.runStep(action); err != nil {
			return res, err
		}
	}
	r, err := a.writeReceipt()
	if err != nil {
		return res, err
	}
	res.Status, res.Receipt, res.ReceiptPath = StatusApplied, &r, filepath.Join(a.journal, "receipt.json")
	return res, nil
}

// Use the same evidence marker for the v1 refusal and private comparison.
func (p Plan) inventoryEvidencePath() (string, bool) {
	for _, o := range p.Objects {
		if o.Class == ClassRuntime && strings.HasPrefix(o.Evidence, inventoryEvidencePrefix) {
			return o.Path, true
		}
	}
	return "", false
}

func hasAction(p Plan, kind string) bool {
	for _, a := range p.Actions {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

func (a *applier) fault(point string) error {
	if a.env.Fault == nil {
		return nil
	}
	return a.env.Fault(point)
}

// checkHost re-observes the host: same machine, DATA filesystem and
// hostname, and the same mount and DATA device in the plan's boot; the same
// boot whenever the plan rolls back forwarding.
func (a *applier) checkHost() error {
	facts, err := a.env.Facts(a.ctx, a.ip)
	if err != nil {
		return refused(RefusalObservationFailed, "host")
	}
	h := a.plan.Host
	st, uuid, err := observeData(a.env, a.fs, h.DataDir)
	if err != nil {
		return refused(RefusalUnsafeDataDirectory, h.DataDir)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != a.env.RootUID || st.Mode&07777 != 0700 {
		return refused(RefusalUnsafeDataDirectory, h.DataDir)
	}
	now := Host{MachineIDHash: facts.MachineIDHash, BootID: facts.BootID, MountID: facts.MountID, FilesystemUUID: uuid, DataDevice: uint64(st.Dev), DataInode: st.Ino}
	if err = hostRefusal(installer.CompareDataIdentity(h.dataIdentity(), now.dataIdentity())); err != nil {
		return err
	}
	if facts.Hostname != h.Hostname {
		return refused(RefusalHostChanged, "hostname")
	}
	if hasAction(a.plan, ActionForwardingRollback) && facts.BootID != h.BootID {
		return refused(RefusalHostChanged, "boot")
	}
	return nil
}

type journalStatus int

const (
	journalAbsent journalStatus = iota
	journalCreating
	journalCommitted
)

// journalState classifies DATA/service-teardown. Only this plan's own
// journal may be there: another digest's journal is refused.
func (a *applier) journalState() (journalStatus, error) {
	root := filepath.Join(a.layout.DataDir, JournalDirName)
	o, err := a.fs.lookup(root)
	if errors.Is(err, errAbsent) {
		return journalAbsent, nil
	}
	if err != nil {
		return 0, refused(RefusalForeignJournal, root)
	}
	defer o.close()
	if o.st.Mode&unix.S_IFMT != unix.S_IFDIR || o.st.Uid != a.env.RootUID || o.st.Gid != a.env.RootGID || o.st.Mode&07777 != 0700 {
		return 0, refused(RefusalForeignJournal, root)
	}
	names, err := o.names(4)
	if err != nil {
		return 0, refused(RefusalForeignJournal, root)
	}
	switch strings.Join(names, ",") {
	case "":
		return journalAbsent, nil
	case a.sha:
		return journalCommitted, nil
	case a.sha + ".creating":
		return journalCreating, nil
	}
	return 0, refused(RefusalForeignJournal, root)
}

// commitJournal creates DATA/service-teardown/<sha> through <sha>.creating:
// plan.json and steps/ are written and fsynced first, then one
// renameat2(RENAME_NOREPLACE) commits it (§3.4 step 2).
func (a *applier) commitJournal(planBytes []byte, state journalStatus) error {
	data, err := a.fs.openDir(a.layout.DataDir)
	if err != nil {
		return refused(RefusalUnsafeDataDirectory, a.layout.DataDir)
	}
	defer unix.Close(data)
	if err = mkdirOwned(data, JournalDirName, a.env.RootUID, a.env.RootGID); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	root, err := a.fs.openDir(filepath.Join(a.layout.DataDir, JournalDirName))
	if err != nil {
		return refused(RefusalForeignJournal, JournalDirName)
	}
	defer unix.Close(root)
	tmp := a.sha + ".creating"
	if state != journalCreating {
		if err = mkdirOwned(root, tmp, a.env.RootUID, a.env.RootGID); err != nil {
			return err
		}
	}
	if err = a.fault("journal:after-mkdir"); err != nil {
		return err
	}
	dir, err := a.fs.openDir(filepath.Join(a.layout.DataDir, JournalDirName, tmp))
	if err != nil {
		return refused(RefusalForeignJournal, tmp)
	}
	defer unix.Close(dir)
	names, err := dirNames(dir, 3)
	if err != nil {
		return refused(RefusalForeignJournal, tmp)
	}
	have := map[string]bool{}
	for _, n := range names {
		if n != "plan.json" && n != "steps" {
			return refused(RefusalRecoveryRequired, filepath.Join(JournalDirName, tmp, n))
		}
		have[n] = true
	}
	if have["plan.json"] {
		b, err := a.readRecord(filepath.Join(a.layout.DataDir, JournalDirName, tmp, "plan.json"), MaxPlanBytes)
		if err != nil || !bytes.Equal(b, planBytes) {
			return refused(RefusalRecoveryRequired, "plan.json")
		}
	} else if err = writeNewAt(dir, "plan.json", planBytes, a.env.RootUID, a.env.RootGID); err != nil {
		return err
	}
	if err = a.fault("journal:after-plan"); err != nil {
		return err
	}
	if !have["steps"] {
		if err = mkdirOwned(dir, "steps", a.env.RootUID, a.env.RootGID); err != nil {
			return err
		}
	}
	if err = fsync(dir); err != nil {
		return err
	}
	if err = a.fault("journal:before-commit"); err != nil {
		return err
	}
	if err = unix.Renameat2(root, tmp, root, a.sha, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err = fsync(root); err != nil {
		return err
	}
	return fsync(data)
}

func (a *applier) checkJournalPlan(planBytes []byte) error {
	b, err := a.readRecord(filepath.Join(a.journal, "plan.json"), MaxPlanBytes)
	if err != nil || !bytes.Equal(b, planBytes) {
		return refused(RefusalForeignJournal, "plan.json")
	}
	o, err := a.fs.lookup(filepath.Join(a.journal, "steps"))
	if err != nil {
		return refused(RefusalRecoveryRequired, "steps")
	}
	defer o.close()
	if o.st.Mode&unix.S_IFMT != unix.S_IFDIR || o.st.Uid != a.env.RootUID || o.st.Mode&07777 != 0700 {
		return refused(RefusalRecoveryRequired, "steps")
	}
	names, err := o.names(4*len(a.plan.Actions) + 2)
	if err != nil {
		return refused(RefusalRecoveryRequired, "steps")
	}
	allowed := map[string]bool{}
	for _, act := range a.plan.Actions {
		allowed[stepName(act, "intent")] = true
		allowed[stepName(act, "result")] = true
	}
	for _, n := range names {
		if !allowed[n] {
			return refused(RefusalRecoveryRequired, filepath.Join("steps", n))
		}
	}
	return nil
}

// readRecord reads a root-owned 0600 single-link regular file from the
// journal through the safe openers.
func (a *applier) readRecord(path string, limit int64) ([]byte, error) {
	o, err := a.fs.lookup(path)
	if err != nil {
		return nil, err
	}
	defer o.close()
	if o.st.Mode&unix.S_IFMT != unix.S_IFREG || o.st.Uid != a.env.RootUID || o.st.Mode&07777 != 0600 || o.st.Nlink != 1 {
		return nil, errors.New("unsafe journal record")
	}
	return o.readAll(limit)
}

// stepName is NNN-<kind>.<phase>.json; the kind is mapped to a constant so
// no plan text reaches a path.
func stepName(act Action, phase string) string {
	kind := "invalid"
	for _, k := range []string{ActionUnitStop, ActionForwardingRollback, ActionUnitStopOneshot, ActionResetFailed, ActionVerifyStopped, ActionArchive, ActionDaemonReload} {
		if act.Kind == k {
			kind = k
		}
	}
	if phase != "result" {
		phase = "intent"
	}
	return fmt.Sprintf("%03d-%s.%s.json", act.Step, kind, phase)
}

func (a *applier) readStep(act Action, phase string) (stepRecord, bool, error) {
	var r stepRecord
	name := stepName(act, phase)
	b, err := a.readRecord(filepath.Join(a.journal, "steps", name), maxStepRecord)
	if errors.Is(err, errAbsent) {
		return r, false, nil
	}
	if err != nil {
		return r, false, refused(RefusalRecoveryRequired, stepName(act, phase))
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF || r.Version != 1 || r.PlanSHA256 != a.sha || r.Step != act.Step || r.Kind != act.Kind || r.Object != act.Object || r.Phase != phase {
		return r, false, refused(RefusalRecoveryRequired, stepName(act, phase))
	}
	return r, true, nil
}

func (a *applier) writeStep(act Action, phase string, r stepRecord) error {
	r.Version, r.PlanSHA256, r.Step, r.Kind, r.Object, r.Phase = 1, a.sha, act.Step, act.Kind, act.Object, phase
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	dir, err := a.fs.openDir(filepath.Join(a.journal, "steps"))
	if err != nil {
		return refused(RefusalRecoveryRequired, "steps")
	}
	defer unix.Close(dir)
	return writeNewAt(dir, stepName(act, phase), append(b, '\n'), a.env.RootUID, a.env.RootGID)
}

// loadResults reads every committed result first, so the post-condition of
// an earlier step can be re-checked at the place a later archive moved it to.
func (a *applier) loadResults() error {
	for _, act := range a.plan.Actions {
		r, ok, err := a.readStep(act, "result")
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if _, intent, err := a.readStep(act, "intent"); err != nil || !intent {
			return refused(RefusalRecoveryRequired, stepName(act, "intent"))
		}
		a.results[act.Step] = r
		if act.Kind == ActionArchive {
			if r.ArchivedTo == "" {
				return refused(RefusalRecoveryRequired, stepName(act, "result"))
			}
			a.moved[act.Object] = r.ArchivedTo
		}
	}
	return nil
}

// locate maps a path through the archives already done.
func (a *applier) locate(path string) string {
	for from, to := range a.moved {
		if path == from {
			return to
		}
		if strings.HasPrefix(path, from+"/") {
			return to + path[len(from):]
		}
	}
	return path
}

type observation int

const (
	observedPre observation = iota
	observedPost
	observedOther
)

// runStep: a step with a result is skipped after its post-condition is
// re-checked. A step with only an intent is observed: post-state → write the
// result; pre-state → act; anything else → teardown_recovery_required.
func (a *applier) runStep(act Action) error {
	if r, ok := a.results[act.Step]; ok {
		if a.observe(act) != observedPost {
			return refused(RefusalRecoveryRequired, act.Object)
		}
		if act.Kind == ActionArchive {
			a.recordAnchor(act.Object, r.ArchivedTo)
		}
		return nil
	}
	_, intent, err := a.readStep(act, "intent")
	if err != nil {
		return err
	}
	point := fmt.Sprintf("step:%03d:", act.Step)
	// Unit and check steps are idempotent, so they always act (a stop also
	// cancels a pending restart and lets systemd remove the RuntimeDirectory
	// of a unit that looks stopped). An archive or a rollback found done
	// without our intent was done by someone else.
	idempotent := act.Kind != ActionArchive && act.Kind != ActionForwardingRollback
	switch obs := a.observe(act); {
	case obs == observedPost && intent && !idempotent:
	case obs == observedPre || (obs == observedPost && idempotent):
		if err = a.precheck(act); err != nil {
			return err
		}
		if !intent {
			if err = a.writeStep(act, "intent", stepRecord{Identity: act.Identity}); err != nil {
				return err
			}
			if err = a.fault(point + "after-intent"); err != nil {
				return err
			}
		}
		if err = a.act(act); err != nil {
			return err
		}
		if err = a.fault(point + "after-act"); err != nil {
			return err
		}
		if a.observe(act) != observedPost {
			return a.postFailure(act)
		}
	default:
		return a.postFailure(act)
	}
	r := stepRecord{Outcome: a.outcome(act), Identity: act.Identity}
	if act.Kind == ActionArchive {
		r.ArchivedTo = a.target(act)
		a.moved[act.Object] = r.ArchivedTo
		a.recordAnchor(act.Object, r.ArchivedTo)
	}
	if err = a.writeStep(act, "result", r); err != nil {
		return err
	}
	a.results[act.Step] = r
	return a.fault(point + "after-result")
}

func (a *applier) postFailure(act Action) error {
	switch act.Kind {
	case ActionVerifyStopped:
		return refused(RefusalHelperNotStopped, act.Object)
	case ActionUnitStop, ActionUnitStopOneshot, ActionResetFailed:
		return refused(RefusalUnitNotStopped, act.Object)
	case ActionForwardingRollback:
		return refused(RefusalForwardingOutside, act.Object)
	}
	return refused(RefusalRecoveryRequired, act.Object)
}

func (a *applier) outcome(act Action) string {
	switch act.Kind {
	case ActionUnitStop, ActionUnitStopOneshot:
		return "stopped"
	case ActionResetFailed:
		return "reset"
	case ActionVerifyStopped:
		return "helper_cgroup_unpopulated"
	case ActionForwardingRollback:
		return ForwardingRolledBack
	case ActionArchive:
		return "archived"
	case ActionDaemonReload:
		return "units_not_found"
	}
	return "done"
}

func unitOf(object string) (string, bool) {
	name, ok := strings.CutPrefix(object, "unit:")
	if !ok || (name != serviceinstall.NodeUnitName && name != serviceinstall.HelperUnitName && name != serviceinstall.NetworkUnitName) {
		return "", false
	}
	return name, true
}

func (a *applier) plannedUnit(name string) (Unit, bool) {
	for _, u := range a.plan.Units {
		if u.Name == name {
			return u, true
		}
	}
	return Unit{}, false
}

// observe classifies the live state of one action's object.
func (a *applier) observe(act Action) observation {
	switch act.Kind {
	case ActionUnitStop, ActionUnitStopOneshot, ActionResetFailed:
		name, ok := unitOf(act.Object)
		if !ok {
			return observedOther
		}
		s, err := a.env.Units(a.ctx, name)
		if err != nil {
			return observedOther
		}
		if s.LoadState == "not-found" && s.ActiveState == "inactive" && s.FragmentPath == "" {
			// After the unit file is archived and systemd reloaded.
			if a.archivedUnitFile(name) {
				return observedPost
			}
			return observedOther
		}
		u, ok := a.plannedUnit(name)
		if !ok || s.FragmentPath != u.FragmentPath || s.DropInPaths != "" || s.LoadState != u.LoadState {
			return observedOther
		}
		stopped := s.MainPID == 0 && (s.ActiveState == "inactive" || s.ActiveState == "failed")
		if act.Kind == ActionResetFailed {
			stopped = s.MainPID == 0 && s.ActiveState == "inactive"
		}
		if stopped {
			return observedPost
		}
		return observedPre
	case ActionVerifyStopped:
		if a.helperStopped() {
			return observedPost
		}
		return observedPre
	case ActionForwardingRollback:
		return a.observeForwarding()
	case ActionArchive:
		return a.observeArchive(act)
	case ActionDaemonReload:
		if a.unitsGone() {
			return observedPost
		}
		return observedPre
	}
	return observedOther
}

func (a *applier) archivedUnitFile(name string) bool {
	_, ok := a.moved[serviceinstall.TeardownUnitDir+"/"+name]
	return ok
}

// helperStopped: the helper's delegated cgroup subtree is unpopulated
// (cgroup.events "populated 0", or the cgroup removed) and its
// RuntimeDirectory is gone (§3.4 step 4).
func (a *applier) helperStopped() bool {
	if _, err := a.fs.lookup(serviceinstall.TeardownRuntimeDir); !errors.Is(err, errAbsent) {
		return false
	}
	if a.env.CgroupRoot == "" {
		return false
	}
	o, err := a.fs.lookup(a.env.CgroupRoot)
	if errors.Is(err, errAbsent) {
		return true
	}
	if err != nil {
		return false
	}
	isDir := o.st.Mode&unix.S_IFMT == unix.S_IFDIR
	o.close()
	if !isDir {
		return false
	}
	ev, err := a.fs.lookup(a.env.CgroupRoot + "/cgroup.events")
	if err != nil {
		return false
	}
	b, err := ev.readAll(4096)
	ev.close()
	if err != nil {
		return false
	}
	populated := ""
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok && k == "populated" {
			if populated != "" {
				return false
			}
			populated = v
		}
	}
	return populated == "0"
}

func (a *applier) unitsGone() bool {
	for _, u := range a.plan.Units {
		if !u.Planned {
			continue
		}
		s, err := a.env.Units(a.ctx, u.Name)
		if err != nil || s.LoadState != "not-found" || s.ActiveState != "inactive" || s.FragmentPath != "" || s.MainPID != 0 {
			return false
		}
	}
	return true
}

// observeForwarding reads the current-boot transaction's entry names only.
func (a *applier) observeForwarding() observation {
	// The journal may already be in its anchor: archived with a result
	// (locate), or renamed by an archive interrupted before its result.
	if hostpath.Component(a.plan.Host.BootID) != nil {
		return observedOther
	}
	dir := a.locate(filepath.Join(a.layout.NetworkJournal, a.plan.Host.BootID))
	fd, err := a.fs.openDir(dir)
	if errors.Is(err, errAbsent) {
		for _, act := range a.plan.Actions {
			if act.Kind == ActionArchive && act.Object == a.layout.NetworkJournal {
				fd, err = a.fs.openDir(a.target(act) + "/" + a.plan.Host.BootID)
			}
		}
	}
	if err != nil {
		return observedOther
	}
	names, err := dirNames(fd, 8)
	unix.Close(fd)
	if err != nil {
		return observedOther
	}
	switch strings.Join(names, ",") {
	case "complete.json,intent.json":
		return observedPre
	case "complete.json,intent.json,rollback.json,rolled-back.json":
		return observedPost
	}
	return observedOther
}

// archiveRoots are the per-filesystem archive roots (§3.4 step 6); DATA is
// tried first because it may lie below /var/lib.
func (a *applier) archiveRoot(path string) (string, bool) {
	best := ""
	for _, root := range []string{a.layout.DataDir, "/etc", "/opt", "/var/lib"} {
		if strings.HasPrefix(path, root+"/") && len(root) > len(best) {
			best = root
		}
	}
	return best, best != ""
}

func (a *applier) anchorPath(root string) string { return root + "/" + AnchorPrefix + a.sha }

func (a *applier) target(act Action) string {
	root, _ := a.archiveRoot(act.Object)
	return a.anchorPath(root) + "/" + fmt.Sprintf("%03d-%s", act.Step, filepath.Base(act.Object))
}

func (f *fsys) sameIdentity(path string, st unix.Stat_t, want *Identity) bool {
	if want == nil {
		return false
	}
	got := identityOf(st)
	return got.Type == want.Type && f.deviceMatches(path, want.Stamp, want.Device, got.Device) && got.Inode == want.Inode && got.Mode == want.Mode && got.UID == want.UID && got.GID == want.GID && got.Links == want.Links
}

// observeArchive: pre = the object at its path with the planned identity
// and the target absent; post = the path absent and the target holding the
// same inode.
func (a *applier) observeArchive(act Action) observation {
	if _, ok := a.archiveRoot(act.Object); !ok || act.Identity == nil {
		return observedOther
	}
	// Identity only (fstatat): nothing is opened.
	target := a.target(act)
	src, serr := a.fs.stat(act.Object)
	dst, derr := a.fs.stat(target)
	switch {
	case serr == nil && errors.Is(derr, errAbsent) && a.fs.sameIdentity(act.Object, src, act.Identity):
		return observedPre
	case errors.Is(serr, errAbsent) && derr == nil && a.fs.sameIdentity(target, dst, act.Identity):
		return observedPost
	}
	return observedOther
}

// precheckAll runs every pre-state identity check of a fresh run before the
// journal exists (and is all --check does past the re-derivation).
// On a resume it covers every archive without a result, so a hostile change
// found anywhere stops the run before any further step acts.
func (a *applier) precheckAll() error {
	roots := map[string]bool{}
	for _, act := range a.plan.Actions {
		if _, done := a.results[act.Step]; act.Kind != ActionArchive || done {
			continue
		}
		root, ok := a.archiveRoot(act.Object)
		if !ok {
			return refused(RefusalRecoveryRequired, act.Object)
		}
		if !roots[root] {
			roots[root] = true
			if err := a.checkAnchor(root); err != nil {
				return err
			}
		}
	}
	for _, act := range a.plan.Actions {
		if _, done := a.results[act.Step]; act.Kind != ActionArchive || done {
			continue
		}
		switch a.observe(act) {
		case observedPre:
			if err := a.precheck(act); err != nil {
				return err
			}
		case observedPost:
			// Renamed by an interrupted run of this plan: the intent must
			// exist (checked when the step runs).
		default:
			return refused(RefusalRecoveryRequired, act.Object)
		}
	}
	return nil
}

// checkAnchor is the read-only form of ensureAnchor: the anchor and its
// .creating form are absent or this plan's own.
func (a *applier) checkAnchor(root string) error {
	parent, err := a.fs.openDir(root)
	if err != nil {
		return refused(RefusalRecoveryRequired, root)
	}
	unix.Close(parent)
	owner := a.ownerRecord(root)
	name := root + "/" + AnchorPrefix + a.sha
	fd, err := a.openAnchor(name, owner, true)
	if err == nil {
		unix.Close(fd)
	} else if !errors.Is(err, errAbsent) {
		return err
	}
	fd, err = a.openAnchor(name+".creating", owner, false)
	if err == nil {
		unix.Close(fd)
	} else if !errors.Is(err, errAbsent) {
		return err
	}
	return nil
}

func (a *applier) ownerRecord(root string) []byte {
	owner, _ := json.Marshal(anchorOwner{Version: 1, Kind: AnchorKind, PlanSHA256: a.sha, Root: root})
	return append(owner, '\n')
}

// precheck re-checks an action's identity right before it acts.
func (a *applier) precheck(act Action) error {
	switch act.Kind {
	case ActionArchive:
		return a.precheckArchive(act)
	case ActionForwardingRollback:
		if !hasAction(a.plan, ActionVerifyStopped) || !a.helperStopped() {
			return refused(RefusalHelperNotStopped, act.Object)
		}
	}
	return nil
}

// precheckArchive re-checks the object and everything it carries: for a
// J/P directory every planned child keeps its identity (and non-secret files
// their SHA-256) and no unplanned name appeared; a D directory is checked by
// its own identity only, so no name inside it is opened. No mount may be at
// or below the object, and it must be on the anchor's mount.
func (a *applier) precheckArchive(act Action) error {
	if a.env.Mounts != nil {
		mounts, err := a.env.Mounts()
		if err != nil {
			return refused(RefusalObservationFailed, "mounts")
		}
		for _, m := range mounts {
			if m == act.Object || strings.HasPrefix(m, act.Object+"/") {
				return refused(RefusalMountInside, m)
			}
		}
	}
	if err := a.checkObject(act.Object, act.Identity, a.objects[act.Object]); err != nil {
		return err
	}
	if err := a.checkSameMount(act); err != nil {
		return err
	}
	if act.Identity.Type != "directory" || a.isContentDirectory(act.Object) {
		return nil
	}
	if act.Object == a.layout.Journal {
		return a.checkInstallJournal()
	}
	children := map[string][]string{}
	for path, o := range a.objects {
		if o.State != "present" || o.Class == ClassDirectory {
			continue
		}
		if o.ArchivedWith == act.Object && path != act.Object {
			if err := a.checkObject(path, o.Identity, o); err != nil {
				return err
			}
			children[filepath.Dir(path)] = append(children[filepath.Dir(path)], filepath.Base(path))
		}
	}
	dirs := []string{act.Object}
	for path, o := range a.objects {
		if o.ArchivedWith == act.Object && o.State == "present" && o.Identity != nil && o.Identity.Type == "directory" && o.Class != ClassDirectory {
			dirs = append(dirs, path)
		}
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		o, err := a.fs.lookup(dir)
		if err != nil {
			return refused(RefusalRecoveryRequired, dir)
		}
		names, err := o.names(maxListing)
		o.close()
		if err != nil {
			return refused(RefusalRecoveryRequired, dir)
		}
		want := children[dir]
		sort.Strings(want)
		if strings.Join(names, "/") != strings.Join(want, "/") {
			return refused(RefusalRecoveryRequired, dir)
		}
	}
	return nil
}

// checkInstallJournal: the install journal still holds exactly the records
// the plan bound, with the bound SHA-256s.
func (a *applier) checkInstallJournal() error {
	want := map[string]string{"intent.json": a.plan.Install.IntentSHA256}
	if a.plan.Install.Shape == ShapeComplete {
		want["complete.json"] = a.plan.Install.CompleteSHA256
	}
	o, err := a.fs.lookup(a.layout.Journal)
	if err != nil {
		return refused(RefusalRecoveryRequired, a.layout.Journal)
	}
	names, err := o.names(4)
	o.close()
	if err != nil || len(names) != len(want) {
		return refused(RefusalRecoveryRequired, a.layout.Journal)
	}
	for _, n := range names {
		b, err := a.readRecord(a.layout.Journal+"/"+n, 1<<20)
		if sum, ok := want[n]; !ok || err != nil || FileSHA256(b) != sum {
			return refused(RefusalRecoveryRequired, a.layout.Journal+"/"+n)
		}
	}
	return nil
}

func (a *applier) isContentDirectory(path string) bool {
	return path == a.layout.State || (a.layout.NetworkJournal != "" && path == a.layout.NetworkJournal)
}

// checkObject re-checks one object's identity without following it.
// Secrets are only fstatat'd; other files with a planned hash are re-hashed.
func (a *applier) checkObject(path string, want *Identity, o Object) error {
	if want == nil {
		return refused(RefusalRecoveryRequired, path)
	}
	if o.Secret {
		// Never opened: identity by fstatat alone.
		st, err := a.fs.stat(path)
		if err != nil || !a.fs.sameIdentity(path, st, want) {
			return refused(RefusalRecoveryRequired, path)
		}
		return nil
	}
	obs, err := a.fs.lookup(path)
	if err != nil {
		return refused(RefusalRecoveryRequired, path)
	}
	defer obs.close()
	if !a.fs.sameIdentity(path, obs.st, want) {
		return refused(RefusalRecoveryRequired, path)
	}
	if want.Type == "symlink" {
		if t, err := obs.linkTarget(); err != nil || t != want.Target {
			return refused(RefusalRecoveryRequired, path)
		}
	}
	if want.Type == "file" && want.SHA256 != "" {
		if got, err := obs.sha256(limitFor(path)); err != nil || got != want.SHA256 {
			return refused(RefusalRecoveryRequired, path)
		}
	}
	return nil
}

func (a *applier) act(act Action) error {
	switch act.Kind {
	case ActionUnitStop, ActionUnitStopOneshot:
		name, _ := unitOf(act.Object)
		return a.env.Systemctl(a.ctx, "stop", name)
	case ActionResetFailed:
		name, _ := unitOf(act.Object)
		return a.env.Systemctl(a.ctx, "reset-failed", name)
	case ActionVerifyStopped:
		return nil
	case ActionForwardingRollback:
		if a.config == nil {
			return refused(RefusalRecoveryRequired, serviceinstall.TeardownConfigRoot)
		}
		return a.env.RecoverForwarding(a.ctx, a.config)
	case ActionDaemonReload:
		return a.env.Systemctl(a.ctx, "daemon-reload")
	case ActionArchive:
		return a.archive(act)
	}
	return refused(RefusalRecoveryRequired, act.Object)
}

// archive moves one object into its root's anchor with one
// renameat2(RENAME_NOREPLACE) between held directory descriptors.
func (a *applier) archive(act Action) error {
	root, _ := a.archiveRoot(act.Object)
	anchor, err := a.ensureAnchor(root)
	if err != nil {
		return err
	}
	defer unix.Close(anchor)
	parent, err := a.fs.openDir(filepath.Dir(act.Object))
	if err != nil {
		return refused(RefusalRecoveryRequired, act.Object)
	}
	defer unix.Close(parent)
	base := filepath.Base(act.Object)
	var st unix.Stat_t
	if unix.Fstatat(parent, base, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !a.fs.sameIdentity(act.Object, st, act.Identity) {
		return refused(RefusalRecoveryRequired, act.Object)
	}
	srcMount, err := mountIDAt(parent, base)
	if err != nil {
		return refused(RefusalCrossFilesystem, act.Object)
	}
	dstMount, err := mountIDAt(anchor, "")
	if err != nil || srcMount != dstMount {
		return refused(RefusalCrossFilesystem, act.Object)
	}
	name := filepath.Base(a.target(act))
	if err = a.fault(fmt.Sprintf("archive:%03d:before-rename", act.Step)); err != nil {
		return err
	}
	if err = unix.Renameat2(parent, base, anchor, name, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EXDEV) {
			return refused(RefusalCrossFilesystem, act.Object)
		}
		return refused(RefusalRecoveryRequired, act.Object)
	}
	if err = fsync(anchor); err != nil {
		return err
	}
	return fsync(parent)
}

// checkSameMount refuses, before anything changes, an object that is not on
// the mount of its archive root (where the anchor is made): the rename
// would fail with EXDEV, or, for an object that is itself a mount point,
// move a mount. archive() repeats the check against the opened anchor.
func (a *applier) checkSameMount(act Action) error {
	root, ok := a.archiveRoot(act.Object)
	if !ok {
		return refused(RefusalRecoveryRequired, act.Object)
	}
	rootFD, err := a.fs.openDir(root)
	if err != nil {
		return refused(RefusalRecoveryRequired, root)
	}
	defer unix.Close(rootFD)
	parent, err := a.fs.openDir(filepath.Dir(act.Object))
	if err != nil {
		return refused(RefusalRecoveryRequired, act.Object)
	}
	defer unix.Close(parent)
	src, serr := mountIDAt(parent, filepath.Base(act.Object))
	dst, derr := mountIDAt(rootFD, "")
	if serr != nil || derr != nil || src != dst {
		return refused(RefusalCrossFilesystem, act.Object)
	}
	return nil
}

// mountIDAt is statxMountID; tests substitute it to model a second mount.
var mountIDAt = statxMountID

func statxMountID(dirfd int, name string) (uint64, error) {
	var stx unix.Statx_t
	flags := unix.AT_SYMLINK_NOFOLLOW
	if name == "" {
		flags |= unix.AT_EMPTY_PATH
	}
	if err := unix.Statx(dirfd, name, flags, unix.STATX_MNT_ID, &stx); err != nil {
		return 0, err
	}
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return 0, errors.New("statx mount id unavailable")
	}
	return stx.Mnt_id, nil
}

// ensureAnchor opens (creating if needed) root/AnchorPrefix<sha>. A new
// anchor is made as <name>.creating with its owner record, fsynced, and
// committed by renameat2(RENAME_NOREPLACE). An existing anchor or
// .creating must be root-owned 0700 with this plan's owner record and
// nothing else in a .creating one; otherwise it is foreign and refused.
func (a *applier) ensureAnchor(root string) (int, error) {
	parent, err := a.fs.openDir(root)
	if err != nil {
		return -1, refused(RefusalRecoveryRequired, root)
	}
	defer unix.Close(parent)
	name := AnchorPrefix + a.sha
	owner := a.ownerRecord(root)
	if fd, err := a.openAnchor(root+"/"+name, owner, true); err == nil {
		return fd, nil
	} else if !errors.Is(err, errAbsent) {
		return -1, err
	}
	tmp := name + ".creating"
	fd, err := a.openAnchor(root+"/"+tmp, owner, false)
	if errors.Is(err, errAbsent) {
		if err = mkdirOwned(parent, tmp, a.env.RootUID, a.env.RootGID); err != nil {
			return -1, refused(RefusalRecoveryRequired, root+"/"+tmp)
		}
		if err = fsync(parent); err != nil {
			return -1, err
		}
		if err = a.fault("anchor:" + root + ":after-mkdir"); err != nil {
			return -1, err
		}
		fd, err = a.openAnchor(root+"/"+tmp, owner, false)
	}
	if err != nil {
		return -1, err
	}
	names, err := dirNames(fd, 2)
	if err != nil {
		unix.Close(fd)
		return -1, refused(RefusalForeignJournal, root+"/"+tmp)
	}
	if len(names) == 0 {
		if err = writeNewAt(fd, AnchorOwnerName, owner, a.env.RootUID, a.env.RootGID); err != nil {
			unix.Close(fd)
			return -1, err
		}
	}
	unix.Close(fd)
	if err = a.fault("anchor:" + root + ":after-owner"); err != nil {
		return -1, err
	}
	if err = unix.Renameat2(parent, tmp, parent, name, unix.RENAME_NOREPLACE); err != nil {
		return -1, refused(RefusalRecoveryRequired, root+"/"+name)
	}
	if err = fsync(parent); err != nil {
		return -1, err
	}
	return a.openAnchor(root+"/"+name, owner, true)
}

// openAnchor opens an anchor (or its .creating form) and checks its owner:
// root-owned 0700, and either this plan's owner record (required for a
// committed anchor) or, for .creating only, empty.
func (a *applier) openAnchor(path string, owner []byte, committed bool) (int, error) {
	o, err := a.fs.lookup(path)
	if err != nil {
		if errors.Is(err, errAbsent) {
			return -1, errAbsent
		}
		return -1, refused(RefusalForeignJournal, path)
	}
	st := o.st
	o.close()
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != a.env.RootUID || st.Gid != a.env.RootGID || st.Mode&07777 != 0700 {
		return -1, refused(RefusalForeignJournal, path)
	}
	b, err := a.readRecord(path+"/"+AnchorOwnerName, 4096)
	switch {
	case err == nil && bytes.Equal(b, owner):
	case errors.Is(err, errAbsent) && !committed:
		fd, err := a.fs.openDir(path)
		if err != nil {
			return -1, refused(RefusalForeignJournal, path)
		}
		names, err := dirNames(fd, 1)
		if err != nil || len(names) != 0 {
			unix.Close(fd)
			return -1, refused(RefusalForeignJournal, path)
		}
		return fd, nil
	default:
		return -1, refused(RefusalForeignJournal, path)
	}
	fd, err := a.fs.openDir(path)
	if err != nil {
		return -1, refused(RefusalForeignJournal, path)
	}
	return fd, nil
}

func (a *applier) recordAnchor(object, to string) {
	root, ok := a.archiveRoot(object)
	if !ok {
		return
	}
	if _, done := a.anchors[root]; done {
		return
	}
	if o, err := a.fs.lookup(a.anchorPath(root)); err == nil {
		a.anchors[root] = Anchor{Root: root, Path: a.anchorPath(root), Device: uint64(o.st.Dev), Inode: o.st.Ino}
		o.close()
	}
}

func (a *applier) readReceipt() (Receipt, bool, error) {
	b, err := a.readRecord(filepath.Join(a.journal, "receipt.json"), MaxReceiptBytes)
	if errors.Is(err, errAbsent) {
		return Receipt{}, false, nil
	}
	if err != nil {
		return Receipt{}, false, refused(RefusalRecoveryRequired, "receipt.json")
	}
	r, err := DecodeReceipt(b)
	if err != nil || r.PlanSHA256 != a.sha || r.PlanDigest != a.plan.Digest {
		return Receipt{}, false, refused(RefusalRecoveryRequired, "receipt.json")
	}
	return r, true, nil
}

func (a *applier) writeReceipt() (Receipt, error) {
	r := Receipt{Version: ReceiptVersion, Kind: ReceiptKind, Scope: PlanScope, PlanSHA256: a.sha, PlanDigest: a.plan.Digest, Host: a.plan.Host, Install: a.plan.Install, CP: a.plan.CP, Retained: a.plan.Retained, Forwarding: ForwardingNotPlanned, Units: []string{}, Steps: []StepOutcome{}, Archived: []Archived{}, Anchors: []Anchor{}}
	if o, ok := a.objects["forwarding:"+a.layout.NetworkJournal]; ok && o.State == "present" && o.Disposition == DispositionNone {
		r.Forwarding = ForwardingAlreadyRolledBack
	}
	for _, u := range a.plan.Units {
		if u.Planned {
			r.Units = append(r.Units, u.Name)
		}
	}
	for _, act := range a.plan.Actions {
		res, ok := a.results[act.Step]
		if !ok {
			return r, refused(RefusalRecoveryRequired, act.Object)
		}
		r.Steps = append(r.Steps, StepOutcome{Step: act.Step, Kind: act.Kind, Object: act.Object, Outcome: res.Outcome})
		if act.Kind == ActionForwardingRollback {
			r.Forwarding = ForwardingRolledBack
		}
		if act.Kind == ActionArchive {
			r.Archived = append(r.Archived, Archived{Step: act.Step, From: act.Object, To: res.ArchivedTo, Class: act.Class, Identity: *act.Identity})
		}
	}
	roots := make([]string, 0, len(a.anchors))
	for root := range a.anchors {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	for _, root := range roots {
		anc := a.anchors[root]
		stamp, e := a.fs.stamp(anc.Path, anc.Device)
		if e != nil {
			return Receipt{}, refused(RefusalObservationFailed, anc.Path)
		}
		anc.Stamp = stamp
		r.Anchors = append(r.Anchors, anc)
	}
	r.Digest = r.digest()
	b, err := EncodeReceipt(r)
	if err != nil {
		return r, err
	}
	if err = a.fault("receipt:before"); err != nil {
		return r, err
	}
	dir, err := a.fs.openDir(a.journal)
	if err != nil {
		return r, refused(RefusalRecoveryRequired, a.journal)
	}
	defer unix.Close(dir)
	if err = writeNewAt(dir, "receipt.json", b, a.env.RootUID, a.env.RootGID); err != nil {
		return r, err
	}
	return r, nil
}

// Verify repeats every absence and archive check of a receipt (§3.1). It
// writes nothing, so an independent observer can run it.
func Verify(ctx context.Context, env Environment, receipt []byte) (VerifyReport, error) {
	r, err := DecodeReceipt(receipt)
	if err != nil {
		return VerifyReport{Status: "refused", Problems: []string{RefusalInvalidReceipt}}, err
	}
	if env.Root == "" || env.Units == nil {
		return VerifyReport{Status: "refused"}, refused(RefusalApplySeamMissing, "")
	}
	fs, err := openFS(env.Root, env.RootUID)
	if err != nil {
		return VerifyReport{Status: "refused"}, refused(RefusalObservationFailed, "")
	}
	defer fs.close()
	report := verifyReceipt(ctx, env, fs, r)
	if report.Status != StatusVerified {
		return report, refused(RefusalRecoveryRequired, "")
	}
	return report, nil
}

func verifyReceipt(ctx context.Context, env Environment, fs *fsys, r Receipt) VerifyReport {
	report := VerifyReport{Status: StatusVerified, Problems: []string{}}
	problem := func(s string) { report.Problems = append(report.Problems, s) }
	if ctx == nil || ctx.Err() != nil {
		return VerifyReport{Status: "failed", Problems: []string{"verification_interrupted"}}
	}
	// Preserve the initial observations. A unit probe can block while an
	// archive changes, so repeat the filesystem checks after the last probe.
	report.Checked += len(r.Anchors) + len(r.Archived)
	verifyReceiptArchive(env, fs, r, problem)
	for _, name := range r.Units {
		report.Checked++
		s, err := env.Units(ctx, name)
		if err != nil || s.LoadState != "not-found" || s.ActiveState != "inactive" || s.FragmentPath != "" || s.MainPID != 0 {
			problem("unit_present:" + name)
		}
	}
	if len(report.Problems) == 0 && ctx.Err() == nil {
		verifyReceiptArchive(env, fs, r, problem)
	}
	report.Checked++
	if o, err := fs.lookup(serviceinstall.TeardownRuntimeDir); !errors.Is(err, errAbsent) {
		if err == nil {
			o.close()
		}
		problem("runtime_directory_present")
	}
	if ctx.Err() != nil {
		problem("verification_interrupted")
	}
	if len(report.Problems) > 0 {
		report.Status = "failed"
	}
	return report
}

func verifyReceiptArchive(env Environment, fs *fsys, r Receipt, problem func(string)) {
	for _, anc := range r.Anchors {
		o, err := fs.lookup(anc.Path)
		if err != nil {
			problem("anchor_missing:" + anc.Path)
			continue
		}
		if o.st.Mode&unix.S_IFMT != unix.S_IFDIR || o.st.Uid != env.RootUID || o.st.Mode&07777 != 0700 || !fs.deviceMatches(anc.Path, anc.Stamp, anc.Device, uint64(o.st.Dev)) || o.st.Ino != anc.Inode {
			problem("anchor_changed:" + anc.Path)
		}
		o.close()
		owner, _ := json.Marshal(anchorOwner{Version: 1, Kind: AnchorKind, PlanSHA256: r.PlanSHA256, Root: anc.Root})
		rec, err := fs.lookup(anc.Path + "/" + AnchorOwnerName)
		if err != nil {
			problem("anchor_owner:" + anc.Path)
			continue
		}
		b, err := rec.readAll(4096)
		rec.close()
		if err != nil || !bytes.Equal(b, append(owner, '\n')) {
			problem("anchor_owner:" + anc.Path)
		}
	}
	for _, x := range r.Archived {
		// Identity only (fstatat): no archived object is opened.
		if _, err := fs.stat(x.From); !errors.Is(err, errAbsent) {
			problem("still_present:" + x.From)
		}
		st, err := fs.stat(x.To)
		if err != nil {
			problem("archive_missing:" + x.To)
			continue
		}
		id := x.Identity
		if !fs.sameIdentity(x.To, st, &id) {
			problem("archive_changed:" + x.To)
		}
	}
}

// mkdirOwned creates a root-only 0700 directory relative to dirfd.
func mkdirOwned(dirfd int, name string, uid, gid uint32) error {
	if err := unix.Mkdirat(dirfd, name, 0700); err != nil {
		return err
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err = unix.Fchown(fd, int(uid), int(gid)); err != nil {
		return err
	}
	if err = unix.Fchmod(fd, 0700); err != nil {
		return err
	}
	return fsync(fd)
}

// writeNewAt writes one record exclusively (O_EXCL|O_NOFOLLOW, 0600),
// fsyncs it and its directory.
func writeNewAt(dirfd int, name string, b []byte, uid, gid uint32) error {
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			unix.Close(fd)
		}
	}()
	if err = unix.Fchown(fd, int(uid), int(gid)); err != nil {
		return err
	}
	if err = unix.Fchmod(fd, 0600); err != nil {
		return err
	}
	for written := 0; written < len(b); {
		n, err := unix.Write(fd, b[written:])
		if err != nil {
			return err
		}
		written += n
	}
	if err = fsync(fd); err != nil {
		return err
	}
	closed = true
	if err = unix.Close(fd); err != nil {
		return err
	}
	return fsync(dirfd)
}
