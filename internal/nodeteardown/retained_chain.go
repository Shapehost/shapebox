package nodeteardown

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// Private offline comparison only. Pins are the complete, ordered history
// retained independently after successful original teardown verification.
// The observation must include every journal and every anchor-like name,
// including unknown names. No filesystem operations or authority to adopt.
type retainedPin struct{ PlanSHA256, ReceiptSHA256 string }
type retainedJournal struct {
	Name          string
	Plan, Receipt []byte
}
type retainedObservation struct {
	Journals []retainedJournal
	Anchors  []Anchor
	// Keys are observed archive destinations, never the reusable source paths.
	Targets map[string]Identity
}

// Local portion of a private installation review. The original, independently
// retained pins are inputs. Reconstructing them from today's directory would
// allow a reinstall to select its own history.
type installationObservation struct {
	NodeID       string
	Journal      Install
	DataIdentity [32]byte
}

// Each original installation supplies its own independently saved inputs.
// The Linux reviewer also verifies the canonical plan and original DATA
// identity under the exclusive lock.
type retainedInstallation struct {
	expected       installationObservation
	plan, decision []byte
}

func retainedDecisionMatches(cp CP, host Host, installDigest string, raw []byte) bool {
	d, ok := completedInventoryDecision(raw)
	if !ok {
		return false
	}
	bound, err := bindDecision(cp, host, installDigest, &d, FileSHA256(raw))
	return err == nil && bound == cp
}

// Require one independently saved decision per pinned receipt, in witness
// order. This attributes history only. It never combines approvals.
func retainedDecisionsMatch(host Host, pins []retainedPin, journals []retainedJournal, originals []retainedInstallation) bool {
	if !retainedWitnessPins(pins) || len(journals) != len(pins) || len(originals) != len(pins) {
		return false
	}
	for i, pin := range pins {
		j := journals[i]
		original := originals[i]
		if j.Name != pin.PlanSHA256 || len(j.Receipt) > MaxReceiptBytes || FileSHA256(j.Receipt) != pin.ReceiptSHA256 {
			return false
		}
		r, err := DecodeReceipt(j.Receipt)
		if err != nil || r.Host != host || r.PlanSHA256 != pin.PlanSHA256 ||
			r.Install != original.expected.Journal || r.CP.NodeID != original.expected.NodeID ||
			!retainedDecisionMatches(r.CP, host, r.Install.PlanDigest, original.decision) {
			return false
		}
	}
	return true
}

// retainedChainMatches compares a deliberately narrow same-boot projection
// of completed, enrolled, four-root lab archives. Different archives can reuse an
// original source name, but cannot repeat an archived inode or install plan.
func retainedChainMatches(host Host, pins []retainedPin, observed retainedObservation) bool {
	const maxRuns = 32
	if len(pins) == 0 || len(pins) > maxRuns || len(observed.Journals) != len(pins) || len(observed.Anchors) != 4*len(pins) ||
		len(observed.Targets) > 4096 || !hexDigest.MatchString(host.MachineIDHash) || host.Hostname == "" ||
		!fsidentity.ValidUUID(host.BootID) || !fsidentity.ValidUUID(host.FilesystemUUID) ||
		host.DataDevice == 0 || host.DataInode == 0 || host.MountID == "" || !strings.HasPrefix(host.DataDir, "/var/lib/") ||
		len(host.DataDir) > 4096 || path.Clean(host.DataDir) != host.DataDir || strings.ContainsRune(host.DataDir, 0) {
		return false
	}
	anchors := map[string]Anchor{}
	for _, a := range observed.Anchors {
		if len(a.Path) > 4096 || len(a.Root) > 4096 {
			return false
		}
		anchors[a.Path] = a
	}
	if len(anchors) != len(observed.Anchors) {
		return false
	}
	remaining := 64 << 20
	bindings := map[string]bool{}
	nodes := map[string]bool{}
	inodes := map[[2]uint64]bool{{host.DataDevice, host.DataInode}: true}
	claim := func(device, inode uint64) bool {
		id := [2]uint64{device, inode}
		if device == 0 || inode == 0 || inodes[id] {
			return false
		}
		inodes[id] = true
		return true
	}
	count := 0
	for i, pin := range pins {
		j := observed.Journals[i]
		if len(j.Plan) > MaxPlanBytes || len(j.Receipt) > MaxReceiptBytes {
			return false
		}
		remaining -= len(j.Plan) + len(j.Receipt)
		if remaining < 0 || j.Name != pin.PlanSHA256 || FileSHA256(j.Plan) != pin.PlanSHA256 || FileSHA256(j.Receipt) != pin.ReceiptSHA256 {
			return false
		}
		p, err := Decode(j.Plan)
		if err != nil || !p.Applicable || p.Host != host || p.Install.Shape != ShapeComplete ||
			p.CP.Enrollment != EnrollmentEnrolled || p.CP.Binding != BindingDecisionRecord || p.CP.Verification != VerificationCPUnverified ||
			p.CP.Use != UseLabDrill || !nodeID.MatchString(p.CP.NodeID) || nodes[p.CP.NodeID] {
			return false
		}
		// An install file, journal or decision for one node cannot also bind
		// a distinct installation. Keep the roles separate for legacy encodings.
		for role, digest := range []string{p.Install.PlanDigest, p.Install.InstallPlanFileSHA256, p.Install.IntentSHA256, p.Install.CompleteSHA256, p.CP.DecisionSHA256} {
			if !hexDigest.MatchString(digest) {
				return false
			}
			key := fmt.Sprintf("%d:%s", role, digest)
			if bindings[key] {
				return false
			}
			bindings[key] = true
		}
		nodes[p.CP.NodeID] = true
		r, err := DecodeReceipt(j.Receipt)
		if err != nil || r.PlanSHA256 != j.Name || r.PlanDigest != p.Digest || r.Host != host || r.Install != p.Install || r.CP != p.CP ||
			!slices.Equal(r.Retained, p.Retained) || len(r.Steps) != len(p.Actions) || len(r.Anchors) != 4 {
			return false
		}
		if !retainedActionsMatch(p, r) || !matchRetainedArchive(p, r, anchors, observed.Targets, claim) {
			return false
		}
		count += len(r.Archived)
	}
	return len(anchors) == 0 && count == len(observed.Targets)
}

func matchRetainedArchive(p Plan, r Receipt, anchors map[string]Anchor, targets map[string]Identity, claim func(uint64, uint64) bool) bool {
	host := p.Host
	roots := map[string]Anchor{}
	for _, a := range r.Anchors {
		if a.Path != a.Root+"/"+AnchorPrefix+r.PlanSHA256 || anchors[a.Path] != a || !claim(a.Device, a.Inode) || !a.Stamp.Valid() || a.BootID != "" && a.BootID != host.BootID {
			return false
		}
		roots[a.Root] = a
		delete(anchors, a.Path)
	}
	for _, root := range append(systemArchiveRoots(), host.DataDir) {
		if _, ok := roots[root]; !ok {
			return false
		}
	}
	data := roots[host.DataDir]
	if data.Device != host.DataDevice || (data.BootID != "" && (data.BootID != host.BootID || data.FilesystemUUID != host.FilesystemUUID)) {
		return false
	}
	seen := map[string]bool{}
	used := map[string]bool{}
	n := 0
	for k, act := range p.Actions {
		step := r.Steps[k]
		if act.Step != k+1 || step.Step != act.Step || step.Kind != act.Kind || step.Object != act.Object || step.Outcome == "" {
			return false
		}
		if act.Kind != ActionArchive {
			if outcome, ok := retainedOutcome(act.Kind); !ok || step.Outcome != outcome {
				return false
			}
			continue
		}
		if n >= len(r.Archived) || act.Identity == nil || act.Disposition != DispositionArchive || step.Outcome != "archived" ||
			len(act.Object) > 4096 || path.Clean(act.Object) != act.Object || strings.ContainsRune(act.Object, 0) || seen[act.Object] {
			return false
		}
		seen[act.Object] = true
		root := ""
		for prefix := range roots {
			if strings.HasPrefix(act.Object, prefix+"/") && len(prefix) > len(root) {
				root = prefix
			}
		}
		if root == "" || act.Object == host.DataDir {
			return false
		}
		a := roots[root]
		used[root] = true
		target := a.Path + fmt.Sprintf("/%03d-%s", act.Step, path.Base(act.Object))
		id := *act.Identity
		if id.Stamp != a.Stamp || id.Device != a.Device || !claim(id.Device, id.Inode) || targets[target] != id ||
			r.Archived[n] != (Archived{Step: act.Step, From: act.Object, To: target, Class: act.Class, Identity: id}) {
			return false
		}
		n++
	}
	if n == 0 || n != len(r.Archived) || len(used) != 4 || r.Archived[n-1].From != host.DataDir+"/service-install" {
		return false
	}
	return true
}

func retainedOutcome(kind string) (string, bool) {
	switch kind {
	case ActionUnitStop, ActionUnitStopOneshot:
		return "stopped", true
	case ActionResetFailed:
		return "reset", true
	case ActionVerifyStopped:
		return "helper_cgroup_unpopulated", true
	case ActionForwardingRollback:
		return ForwardingRolledBack, true
	case ActionDaemonReload:
		return "units_not_found", true
	}
	return "", false
}

// Reconstruct the planner's action sequence from the typed objects and
// units. Decode checks canonical encoding, but a plan and receipt can agree
// on a truncated or misdirected sequence.
func retainedActionsMatch(p Plan, r Receipt) bool {
	loaded := map[string]bool{}
	var planned []string
	names := []string{serviceinstall.HelperUnitName, serviceinstall.NetworkUnitName, serviceinstall.NodeUnitName}
	if len(p.Units) != len(names) {
		return false
	}
	for i, u := range p.Units {
		if u.Name != names[i] || u.DropInPaths != "" || (!u.Planned && (u.Name != serviceinstall.NetworkUnitName || u.LoadState != "not-found" || u.FragmentPath != "" || u.UnitFileState != "")) ||
			(u.Planned && u.LoadState != "not-found" && u.FragmentPath != serviceinstall.TeardownUnitDir+"/"+u.Name) {
			return false
		}
		loaded[u.Name] = u.Planned && u.LoadState != "not-found"
		if u.Planned {
			planned = append(planned, u.Name)
		}
	}
	if !slices.Equal(planned, r.Units) {
		return false
	}

	journal := p.Host.DataDir + "/service-install"
	forwarding := "forwarding:" + p.Host.DataDir + "/service-network"
	state := ForwardingNotPlanned
	var archive []Object
	var last Object
	prev := ""
	for _, o := range p.Objects {
		if o.Path <= prev {
			return false
		}
		prev = o.Path
		if o.Path == forwarding && !p.Units[1].Planned {
			return false
		}
		if o.Path == forwarding && o.State == "present" {
			switch o.Disposition {
			case DispositionRollback:
				state = ForwardingRolledBack
			case DispositionNone:
				state = ForwardingAlreadyRolledBack
			default:
				return false
			}
		}
		if o.State != "present" || o.Disposition != DispositionArchive || o.ArchivedWith != "" || o.Class == ClassDirectory {
			continue
		}
		if o.Identity == nil {
			return false
		}
		if o.Path == journal {
			last = o
		} else {
			archive = append(archive, o)
		}
	}
	if last.Class != ClassJournal || state != r.Forwarding || len(archive)+1 != len(r.Archived) {
		return false
	}
	actions := p.Actions
	take := func(kind, obj, class, disp string, id *Identity) bool {
		if len(actions) == 0 {
			return false
		}
		a := actions[0]
		actions = actions[1:]
		return a.Kind == kind && a.Object == obj && a.Class == class && a.Disposition == disp &&
			(a.Identity == nil && id == nil || a.Identity != nil && id != nil && *a.Identity == *id)
	}
	for _, kind := range []string{ActionUnitStop, ActionResetFailed} {
		for _, unit := range []string{serviceinstall.NodeUnitName, serviceinstall.HelperUnitName} {
			if loaded[unit] && !take(kind, "unit:"+unit, ClassPlan, DispositionStop, nil) {
				return false
			}
		}
	}
	if !take(ActionVerifyStopped, "cgroup:"+serviceinstall.HelperUnitName, ClassPlan, DispositionStop, nil) {
		return false
	}
	if state == ForwardingRolledBack && !take(ActionForwardingRollback, forwarding, ClassPlan, DispositionRollback, nil) {
		return false
	}
	if loaded[serviceinstall.NetworkUnitName] {
		for _, kind := range []string{ActionUnitStopOneshot, ActionResetFailed} {
			if !take(kind, "unit:"+serviceinstall.NetworkUnitName, ClassPlan, DispositionStop, nil) {
				return false
			}
		}
	}
	for _, o := range append(archive, last) {
		if !take(ActionArchive, o.Path, o.Class, DispositionArchive, o.Identity) {
			return false
		}
	}
	return take(ActionDaemonReload, "systemd", "", DispositionNone, nil) && len(actions) == 0
}
