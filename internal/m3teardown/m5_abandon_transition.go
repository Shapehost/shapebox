package m3teardown

// The w5ppp-i5 abandon shape (AbandonTransitioning, runbook "M-D: abandon
// teardown of the W5‴-stuck installation").
//
// W5‴ stopped at I.5 on the W2‴ install (30 November; report PR #869,
// diagnosis PR #870). The admitted transition TRANSITION_OP 8f6031a3… was
// granted (d9388bde…, expired 17:23:47Z) and the node journaled Intent with
// Authority and no Result. The helper (B4) ran ExecuteTransitionResume up to
// the guarded boot's spawn guard and refused there, before the jailer ran
// (diagnosis §2.1, row 3g). What that left, by the code at REV_S4 1931f0d5
// (checkpoint_transition_launch_linux.go, checkpoint_backend_linux.go
// copyCheckpointPayloadAndBoot, persistent_linux.go
// startPersistentSessionGuardedBoot, checkpoint_network_linux.go
// prepareCheckpointNetwork) and the W5‴ evidence (runtime-i5stop: fleet
// entries=4, persistent-ownership prepared=2 launched=1, cgroup
// persistent/8f6031a3… inode 24035 procs 0, no VMM):
//
//	fleet/<op>.json                                    the transition's route
//	<owner>/persistent-checkpoints/<op>.transition-execution.json
//	<owner>/persistent-checkpoints/<op>.transition-resume-intent.json
//	<owner>/checkpoint-artifacts/<checkpoint>.ownership.json  v3 transition_claimed
//	<owner>/persistent-disks/<op>/{firecracker,jailer}        pinned copies
//	<owner>/persistent-disks/<op>/jails/firecracker/<op>/root/
//	  root.ext4 data.ext4 checkpoint-memory.bin checkpoint-state.bin
//	  vmlinux [initrd]                                 payload and boot copies
//	<owner>/checkpoint-network/<op>.request.json       the rebind request
//	<owner>/persistent-ownership/<op>.prepared.json    975 B, no .launched.json
//	persistent-network/<op>.{intent,staged}.json       the staged allocation
//	/run/netns/ac-persistent-<op>, acpo<op[:10]>, acpn_<op[:12]>
//	/sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent/<op>
//
// and nothing else names the transition: no .launched.json, no
// .transition-resumed.json, no persistent/<op> status record, no network
// ack or active record, no special file in the target jail (the jailer
// never ran). The quarantine allowlist below is that list; every other path
// that names the transition refuses, at plan and at 02q.
//
// The source owner 4e17ad4d… also holds W3‴'s retired and disposed resume
// 620316c8… (its six records exactly, as w5-i2's), the suspend's intent and
// receipt, the checkpoint store and the stopped source jail with its special
// files (the stopped-jail set m5_abandon_special.go admits).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// TransitionLaunchForm is the transitioning shape's transition: its CP rows,
// what the helper prepared for it, and the staged allocation.
type TransitionLaunchForm struct {
	// Op is TRANSITION_OP, the transition's resume attempt and operation.
	Op           string
	TransitionID string
	// CopyMiB is the attempt's additional_disk_mib (the copy hold).
	CopyMiB int64
	// The preparation (I.3) and the artifact policy it names.
	Preparation         string
	PreparationEvidence string
	ArtifactPolicy      string
	// Grant is the one execution grant's execution_sha256 (I.5).
	Grant string
	// CommandSHA256 and Assignment are the transition command the node
	// acknowledged (machine_command_receipts; command-hash.json and the
	// machine's assignment in holds-i5stop).
	CommandSHA256 string
	Assignment    string
	// ManifestSHA256 is the checkpoint manifest's digest (the store's
	// manifest.json file bytes); OwnershipRevision the v3 claim's revision.
	ManifestSHA256    string
	OwnershipRevision int
	// PreparedBytes and RouteBytes are runtime-i5stop's sizes of
	// <op>.prepared.json and fleet/<op>.json.
	PreparedBytes int64
	RouteBytes    int64
	// RuntimeCgroup is the empty runtime cgroup the guarded boot created
	// (present until r4's helper stop, absent after); RuntimeCgroupInode its
	// inode (runtime-i5stop).
	RuntimeCgroup      string
	RuntimeCgroupInode uint64
}

// transitionRecords are the owner-relative records that name the transition
// and are files (the quarantine allowlist's records).
func transitionRecords(a *AbandonSpec) []string {
	op := a.Launch.Op
	return []string{
		"checkpoint-network/" + op + ".request.json",
		"persistent-checkpoints/" + op + ".transition-execution.json",
		"persistent-checkpoints/" + op + ".transition-resume-intent.json",
		"persistent-ownership/" + op + ".prepared.json",
	}
}

// targetWork is the transition's work directory under fleet; targetJail its
// jail root.
func targetWork(fleet string, a *AbandonSpec) string {
	return fleet + "/" + a.Owner + "/persistent-disks/" + a.Launch.Op
}

func targetJail(fleet string, a *AbandonSpec) string {
	return targetWork(fleet, a) + "/jails/firecracker/" + a.Launch.Op + "/root"
}

// targetJailFiles are the target jail's admitted regular files: the payload
// copy (copyCheckpointPayloadAndBoot) and the boot artifacts' copies
// (startPersistentSessionGuardedBoot: vmlinux, and initrd when the profile
// has one). optional names may be absent.
var targetJailFiles = map[string]bool{"root.ext4": true, "data.ext4": true, "checkpoint-memory.bin": true, "checkpoint-state.bin": true, "vmlinux": true}
var targetJailOptional = map[string]bool{"initrd": true}

// targetPayload maps the target jail's payload copies to the manifest
// artifact each must equal (state.bin is small and archived).
var targetPayload = map[string]string{"root.ext4": "root.ext4", "data.ext4": "data.ext4", "checkpoint-memory.bin": "memory.bin"}

// QuarantineAllowlist is every lab path (relative to fleet) the abandoned
// transition may have: the quarantine allowlist of the transitioning shape.
// Kinds: "file", "dir"; a trailing "?" marks an optional entry.
func QuarantineAllowlist(fleet string, a *AbandonSpec) map[string]string {
	out := map[string]string{fleet + "/" + a.Launch.Op + ".json": "file"}
	w := fleet + "/" + a.Owner
	for _, r := range transitionRecords(a) {
		out[w+"/"+r] = "file"
	}
	work := targetWork(fleet, a)
	out[work] = "dir"
	out[work+"/firecracker"] = "file"
	out[work+"/jailer"] = "file"
	for _, d := range []string{"/jails", "/jails/firecracker", "/jails/firecracker/" + a.Launch.Op, "/jails/firecracker/" + a.Launch.Op + "/root"} {
		out[work+d] = "dir"
	}
	for n := range targetJailFiles {
		out[targetJail(fleet, a)+"/"+n] = "file"
	}
	for n := range targetJailOptional {
		out[targetJail(fleet, a)+"/"+n] = "file?"
	}
	return out
}

// transitioningShape is abandonShape for AbandonTransitioning.
func transitioningShape(inv Inventory, fleet string, a *AbandonSpec) error {
	l := a.Launch
	if l == nil || len(a.OwnerRecords) == 0 || len(a.ResumeRecords) == 0 || a.Retirement == "" || a.Disposal == "" || l.Op == "" || l.PreparedBytes <= 0 || l.RouteBytes <= 0 {
		return fmt.Errorf("refusing: the abandon shape %s binds no transition, owner record or retired resume", a.Name)
	}
	w := fleet + "/" + a.Owner
	differs := func(rel string) error {
		return fmt.Errorf("refusing: the abandoned shape differs at %s (abandon %s)", rel, a.Name)
	}
	want := []string{a.Owner, a.Owner + ".json", a.ResumeOp + ".json", l.Op + ".json"}
	sort.Strings(want)
	if got := children(inv, fleet); !reflect.DeepEqual(got, want) {
		return fmt.Errorf("refusing: the fleet holds %v, not exactly the abandoned owner, its route, the retired resume's route and the transition's route (abandon %s)", got, a.Name)
	}
	if inv[w].Kind != "dir" {
		return differs(w)
	}
	for _, r := range []string{a.Owner, a.ResumeOp, l.Op} {
		if inv[fleet+"/"+r+".json"].Kind != "file" {
			return differs(fleet + "/" + r + ".json")
		}
	}
	if r := inv[fleet+"/"+l.Op+".json"]; r.Size != l.RouteBytes || r.UID != 0 || r.Mode != 0o600 {
		return fmt.Errorf("refusing: the transition's route %s is not the helper's %d-byte root 0600 record (%d bytes, uid %d, mode %o; abandon %s)", fleet+"/"+l.Op+".json", l.RouteBytes, r.Size, r.UID, r.Mode, a.Name)
	}
	// The owner's launch records and the transition's prepared record are
	// exactly persistent-ownership/ (no <op>.launched.json: never spawned).
	ownership := []string{}
	for _, r := range a.OwnerRecords {
		if !strings.HasPrefix(r, "persistent-ownership/") || inv[w+"/"+r].Kind != "file" {
			return differs(w + "/" + r)
		}
		ownership = append(ownership, strings.TrimPrefix(r, "persistent-ownership/"))
	}
	sort.Strings(ownership)
	if got := children(inv, w+"/persistent-ownership"); !reflect.DeepEqual(got, ownership) {
		return fmt.Errorf("refusing: the owner's persistent-ownership holds %v, not exactly %v (abandon %s)", got, ownership, a.Name)
	}
	if r := inv[w+"/persistent-ownership/"+l.Op+".prepared.json"]; r.Size != l.PreparedBytes || r.UID != 0 || r.Mode != 0o600 {
		return fmt.Errorf("refusing: %s.prepared.json is not the %d-byte root 0600 record runtime-i5stop listed (%d bytes; abandon %s)", l.Op, l.PreparedBytes, r.Size, a.Name)
	}
	// The checkpoint store: the manifest at its digest, the claimed
	// ownership record (decoded at plan, checkTransitionOwnership).
	for _, c := range []struct{ rel, sha string }{
		{w + "/checkpoint-artifacts/" + a.Checkpoint + ".ownership.json", ""},
		{w + "/checkpoint-artifacts/" + a.Checkpoint + "/manifest.json", l.ManifestSHA256},
	} {
		if r := inv[c.rel]; r.Kind != "file" || (c.sha != "" && r.SHA256 != c.sha) {
			return differs(c.rel)
		}
	}
	// W3‴'s retired and disposed resume: its records exactly.
	resume := map[string]bool{}
	for _, r := range a.ResumeRecords {
		if inv[w+"/"+r].Kind != "file" {
			return differs(w + "/" + r)
		}
		resume[w+"/"+r] = true
	}
	// The quarantine allowlist: every path naming the transition.
	allow := QuarantineAllowlist(fleet, a)
	for rel, kind := range allow {
		r, ok := inv[rel]
		optional := strings.HasSuffix(kind, "?")
		if !ok && optional {
			continue
		}
		if !ok || r.Kind != strings.TrimSuffix(kind, "?") {
			return fmt.Errorf("refusing: the transition's %s %s is missing or not a %s (abandon %s)", kind, rel, strings.TrimSuffix(kind, "?"), a.Name)
		}
	}
	work := targetWork(fleet, a)
	for rel, r := range inv {
		if !under(rel, w) && !under(rel, fleet+"/"+l.Op+".json") {
			continue
		}
		if under(rel, work) {
			if _, ok := allow[rel]; !ok {
				return fmt.Errorf("refusing: %s is in the transition's work directory but not in the quarantine allowlist (abandon %s)", rel, a.Name)
			}
			if r.Kind != "dir" && r.Kind != "file" {
				return fmt.Errorf("refusing: %s in the transition's work directory is a %s (the jailer never ran; abandon %s)", rel, r.Kind, a.Name)
			}
			continue
		}
		if _, ok := allow[rel]; ok || resume[rel] {
			continue
		}
		if strings.Contains(rel, l.Op) || strings.Contains(rel, a.ResumeOp) || strings.Contains(rel, a.Retirement) || strings.Contains(rel, a.Disposal) || strings.Contains(rel, l.TransitionID) {
			return fmt.Errorf("refusing: a path names the transition or the retired resume beyond the quarantine allowlist: %s (abandon %s)", rel, a.Name)
		}
	}
	return nil
}

// transitionOwnership is the subset of the v3 transition ownership record
// (checkpoint.TransitionOwnership at REV_S4) the plan binds by content.
type transitionOwnership struct {
	Version        int             `json:"version"`
	CheckpointID   string          `json:"checkpoint_id"`
	ManifestSHA256 string          `json:"manifest_sha256"`
	Revision       int             `json:"revision"`
	Phase          string          `json:"phase"`
	PriorOwnership json.RawMessage `json:"prior_ownership"`
	Transition     json.RawMessage `json:"transition"`
	Resume         struct {
		OperationID string `json:"operation_id"`
	} `json:"resume"`
}

// checkTransitionOwnership reads the checkpoint store's ownership record at
// plan and requires the claimed transition: version 3, this checkpoint and
// manifest, the bound revision, phase transition_claimed, the resume the
// transition's operation, the transition proof naming it and its transition
// ID, and none of the later phases' fields (runtime, resume_exit, the
// retirements, the disposals).
func (e *Env) checkTransitionOwnership(inv Inventory, a *AbandonSpec) error {
	rel := workspaceRel + "/fleet/" + a.Owner + "/checkpoint-artifacts/" + a.Checkpoint + ".ownership.json"
	r := inv[rel]
	if r.Kind != "file" || r.UID != e.RootUID || r.Mode != 0o600 {
		return fmt.Errorf("refusing: the checkpoint ownership record is not the store's root 0600 record: %s", rel)
	}
	raw, err := e.readSmallBounded(labMount()+"/"+rel, r)
	if err != nil {
		return err
	}
	v, err := exactJSON(raw)
	if err != nil {
		return fmt.Errorf("refusing: the checkpoint ownership record is not one JSON value: %w", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return errors.New("refusing: the checkpoint ownership record is not a JSON object")
	}
	allowed := map[string]bool{"version": true, "checkpoint_id": true, "manifest_sha256": true, "revision": true, "phase": true, "prior_ownership": true, "transition": true, "resume": true}
	for k := range obj {
		if !allowed[k] {
			return fmt.Errorf("refusing: the checkpoint ownership record has %q: a later transition phase than transition_claimed (abandon %s)", k, a.Name)
		}
	}
	var o transitionOwnership
	if err = json.Unmarshal(raw, &o); err != nil {
		return err
	}
	l := a.Launch
	if o.Version != 3 || o.CheckpointID != a.Checkpoint || o.ManifestSHA256 != l.ManifestSHA256 || o.Revision != l.OwnershipRevision || o.Phase != "transition_claimed" ||
		o.Resume.OperationID != l.Op || len(o.PriorOwnership) == 0 || !strings.Contains(string(o.Transition), `"`+l.Op+`"`) || !strings.Contains(string(o.Transition), `"`+l.TransitionID+`"`) {
		return fmt.Errorf("refusing: the checkpoint ownership record is not the v3 transition_claimed claim of %s (version %d, revision %d, phase %q, resume %s; abandon %s)", l.Op, o.Version, o.Revision, o.Phase, o.Resume.OperationID, a.Name)
	}
	return nil
}

// transitioningCP is the transitioning shape's open rows.
func transitioningCP(a *AbandonSpec, policies []AbandonPolicy) AbandonCP {
	l := a.Launch
	return AbandonCP{
		// The admission moved the machine to resuming on the transition's
		// resume; nothing released the machine's reservation.
		Machines:               []AbandonMachine{{ID: a.Machine, Desired: "running", Observed: "resuming", CurrentOp: l.Op, Generation: a.MachineGeneration, Node: a.Node}},
		MachineReservations:    []AbandonMachineHold{{Machine: a.Machine, VCPUs: a.VCPUs, MemoryMiB: a.MemoryMiB, DiskMiB: a.MachineDiskMiB}},
		Checkpoints:            []AbandonCheckpoint{{ID: a.Checkpoint, Machine: a.Machine, State: "transitioning", Source: a.Owner, SuspendOp: a.SuspendOp, Suspended: true, ResumeOp: l.Op}},
		CheckpointReservations: []AbandonCheckpointHold{{Checkpoint: a.Checkpoint, DiskMiB: a.CheckpointMiB}},
		// W3‴'s F.3 resume, retired and disposed, and the transition's own
		// resume attempt with its copy hold; neither recorded a resume.
		Attempts: sortedAttempts([]AbandonAttempt{
			{Op: a.ResumeOp, Checkpoint: a.Checkpoint, Machine: a.Machine, Node: a.Node, Disposals: 1},
			{Op: l.Op, Checkpoint: a.Checkpoint, Machine: a.Machine, Node: a.Node, AdditionalMiB: l.CopyMiB},
		}),
		Retirements:     []AbandonRetirement{},
		OpenRetirements: []AbandonRetirement{{Op: a.Retirement, ResumeOp: a.ResumeOp, Checkpoint: a.Checkpoint, Result: true, Retry: true, Executions: 1}},
		OpenDisposals:   []AbandonDisposal{{Op: a.Disposal, Retirement: a.Retirement, ResumeOp: a.ResumeOp, Checkpoint: a.Checkpoint, Kind: "checkpoint_initial", CopyMiB: a.DisposalCopyMiB, Result: true, Executions: 1}},
		Policies:        policies,
		Preparations: []AbandonPreparation{{ID: l.Preparation, Checkpoint: a.Checkpoint, Machine: a.Machine, Node: a.Node, Policy: policies[0].ID,
			ArtifactPolicy: l.ArtifactPolicy, EvidenceSHA256: l.PreparationEvidence, Expired: true, Accepted: true}},
		TransitionAttempts: []AbandonTransitionAttempt{{Op: l.Op, Preparation: l.Preparation, Policy: policies[0].ID, TransitionID: l.TransitionID,
			LaunchPreparationIssued: true, LaunchPreparationExpired: true, Admitted: true, Grants: []string{l.Grant},
			ReceiptAssignment: l.Assignment, ReceiptCommandSHA256: l.CommandSHA256}},
	}
}

func sortedAttempts(a []AbandonAttempt) []AbandonAttempt {
	sort.Slice(a, func(i, j int) bool { return a[i].Op < a[j].Op })
	return a
}

// TransitioningManifest is what plan binds for the transitioning shape
// beyond the open rows: the runtime cgroup and the staged allocation with
// its host objects.
type TransitioningManifest struct {
	RuntimeCgroup CgroupState   `json:"runtime_cgroup"`
	Staged        StagedNetwork `json:"staged_network"`
	// Netns and Firewall are the staged allocation's host objects the
	// guards accept until 02n releases them (exactly these, as planned).
	Netns    []string      `json:"managed_netns"`
	Firewall FirewallState `json:"firewall"`
}

// CgroupState is one cgroup v2 directory's observation (M5Host.RuntimeCgroup).
type CgroupState struct {
	Path     string   `json:"path"`
	Exists   bool     `json:"exists"`
	Inode    uint64   `json:"inode"`
	Procs    int      `json:"procs"`
	Children []string `json:"children"`
}

// transitioningPlan runs the transitioning shape's plan checks beyond the
// rows and the shape: the claimed ownership record, and the empty runtime
// cgroup at its inode. The staged allocation is bound by plan's forwarding
// check (forwardingPreparedAtPlan) before this runs.
func (e *Env) transitioningPlan(ctx context.Context, m *Manifest) error {
	a := m5Abandon()
	if err := e.checkTransitionOwnership(m.M5.LabFS, a); err != nil {
		return err
	}
	if !running(m.Units[HelperUnit]) {
		return fmt.Errorf("refusing: the transitioning shape's helper is not running (%s/%s); its runtime cgroup and staged allocation are bound with the helper that made them", m.Units[HelperUnit].ActiveState, m.Units[HelperUnit].SubState)
	}
	if m.M5.Transitioning == nil {
		return errors.New("refusing: plan bound no staged network allocation for the transitioning shape")
	}
	cg, err := e.runtimeCgroupAsPlanned(ctx, a)
	if err != nil {
		return err
	}
	m.M5.Transitioning.RuntimeCgroup = cg
	return nil
}

// runtimeCgroupAsPlanned is the runtime cgroup rule until r4's helper stop:
// present, the bound inode, no process, no child.
func (e *Env) runtimeCgroupAsPlanned(ctx context.Context, a *AbandonSpec) (CgroupState, error) {
	h, err := e.m5Host()
	if err != nil {
		return CgroupState{}, err
	}
	cg, err := h.RuntimeCgroup(ctx, a.Launch.RuntimeCgroup)
	if err != nil {
		return CgroupState{}, err
	}
	if !cg.Exists || cg.Path != a.Launch.RuntimeCgroup || cg.Inode != a.Launch.RuntimeCgroupInode || cg.Procs != 0 || len(cg.Children) != 0 {
		b, _ := json.Marshal(cg)
		return CgroupState{}, fmt.Errorf("refusing: the transition's runtime cgroup is not the empty cgroup inode %d the guarded boot left (%s); stop and escalate", a.Launch.RuntimeCgroupInode, b)
	}
	return cg, nil
}

// transitioningConsistent re-checks at apply what plan bound for the
// transitioning shape.
func transitioningConsistent(x *M5Manifest) bool {
	a := m5Abandon()
	isT := a != nil && a.Kind == AbandonTransitioning
	if isT != (x.Transitioning != nil) {
		return false
	}
	if !isT {
		return true
	}
	t, l := x.Transitioning, a.Launch
	return t.RuntimeCgroup.Exists && t.RuntimeCgroup.Path == l.RuntimeCgroup && t.RuntimeCgroup.Inode == l.RuntimeCgroupInode && t.RuntimeCgroup.Procs == 0 && len(t.RuntimeCgroup.Children) == 0 &&
		stagedNetworkMatches(t.Staged, l.Op) && reflect.DeepEqual(t.Netns, []string{"ac-persistent-" + l.Op}) && t.Firewall.NftablesLines > 0 && t.Firewall.IPv4Rules == 0 && t.Firewall.IPv6Rules == 0
}

// transitioningDescription is the allowlist line of the transitioning shape.
func transitioningDescription(s *M5Spec) string {
	a := s.Abandon
	l := a.Launch
	var policies []string
	for _, p := range a.Policies {
		policies = append(policies, p.ID)
	}
	allow := []string{}
	for k, v := range QuarantineAllowlist(workspaceRel+"/fleet", a) {
		allow = append(allow, strings.TrimPrefix(k, workspaceRel+"/fleet/")+" ("+v+")")
	}
	sort.Strings(allow)
	return fmt.Sprintf("binding: ABANDON %s: helper handoff %s run %s (tool %s, config %s, receipt %s): node and helper units and preflight.json only as its target bytes (node unit %s, helper unit %s, preflight.json %s) over backups %v; release %s (0555) beside %s; "+
		"open rows exactly machine %s running/resuming gen %d on the transition %s (reservation %d vCPU/%d MiB/%d MiB, nothing released), checkpoint %s transitioning (suspend %s, reservation %d MiB), resume %s retired (%s) and disposed (%s, %d MiB), the transition's resume attempt %s (copy %d MiB), policies %v expired, preparation %s expired and accepted, transition %s (id %s) admitted, launch preparation issued and expired, one expired grant %s, the node's receipt of its command (assignment %s, command %s), no result, lifecycle, owner observation or cancellation; delivery stage exactly runs %v and inputs %v; "+
		"helper owner %s with exactly %v, manifest %s, ownership v3 transition_claimed revision %d; the retired resume's records exactly %v; quarantine allowlist (every path naming the transition) %v; "+
		"the empty runtime cgroup %s inode %d until 02, gone after; the staged pool allocation %s (closed: host link acpo%s down, table acpn_%s, namespace ac-persistent-%s) accepted by the drain and forwarding checks until 02n, which releases it with the product's Close after the helper stop (expected close: recovery-required-abandon, status 1, only); "+
		"drain without %v, moved by rename to %s/%s before 03; special files only the idle stopped source jail set below %s; the checkpoint's and the target jail's guest images verified in place, not copied",
		a.Name, s.HandoffStage, s.HandoffWork, s.HandoffToolSHA256, s.HandoffConfigSHA256, s.HandoffReceiptSHA256, s.TargetNodeUnitSHA256, s.TargetHelperUnitSHA256, s.TargetPreflightSHA256, a.HandoffBackups, filepath.Dir(helperBExe()), filepath.Dir(helperAExe()),
		a.Machine, a.MachineGeneration, l.Op, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB, a.Checkpoint, a.SuspendOp, a.CheckpointMiB, a.ResumeOp, a.Retirement, a.Disposal, a.DisposalCopyMiB, l.Op, l.CopyMiB,
		policies, l.Preparation, l.Op, l.TransitionID, l.Grant, l.Assignment, l.CommandSHA256, deliveryRunNames(a), deliveryInputNames(a),
		a.Owner, a.OwnerRecords, l.ManifestSHA256, l.OwnershipRevision, a.ResumeRecords, allow,
		l.RuntimeCgroup, l.RuntimeCgroupInode, l.Op, l.Op[:10], l.Op[:12], l.Op,
		abandonSkip(a), labMount(), a.Quarantine, abandonJail(workspaceRel+"/fleet", a))
}

// deliveryRunNames and deliveryInputNames list the bound delivery stage.
func deliveryRunNames(a *AbandonSpec) []string {
	out := []string{}
	if a.Delivery != nil {
		for _, r := range a.Delivery.Runs {
			out = append(out, r.Name)
		}
	}
	return out
}

func deliveryInputNames(a *AbandonSpec) []string {
	out := []string{}
	if a.Delivery != nil {
		for n := range a.Delivery.Inputs {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}
