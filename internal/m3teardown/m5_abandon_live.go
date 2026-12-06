package m3teardown

// The live, paused source VMM of the w3pp-e4 abandon shape (runbook "M-C:
// abandon teardown of the W3″-stuck installation", AbandonSuspending).
//
// W3″ stopped at E.4 (27 November, docs/reports/m5-lab02-w3pp-2026-11-27.md):
// the helper's checkpoint_suspend paused the source guest, wrote the suspend
// intent and created the capture directory, and then Firecracker's
// PUT /snapshot/create outlived the session's 2 s per-call client timeout
// (diagnosis, PR #784). From that point CaptureCheckpoint retains everything
// and never resumes (checkpoint_backend_linux.go), so the guest stays paused,
// the intent stays without a suspended receipt, and every retry refuses on it.
// Unlike W3c and W5, the source's Firecracker therefore still runs (paused)
// when r4 plans: PID 5890, a child of the helper's main process, the jailed
// runtime UID 200000, in the helper's delegated cgroup persistent/<owner>,
// with its network namespace ac-persistent-<owner>, the pool allocation's
// host nftables table, and the jail's API and vsock sockets listening.
//
// Nothing outside r4 stops it. A reboot or a restarted helper would run the
// reboot inventory, which refuses an intent without a receipt ("incomplete
// checkpoint", reboot_inventory_linux.go), and the lab filesystem does not
// survive a reboot. r4's own helper stop (02) is the kill path, with the
// product's shutdown fence (persistent_checkpoint_shutdown.go): the manager's
// session is not "suspended" and the owner has no resume intent, so
// stopCheckpointLocked returns ErrRecoveryRequired and its deferred
// session.Stop() fences the owned child (SIGTERM, 2 s, SIGKILL, 5 s), then
// removes the session's cgroup, namespace and network claim
// (persistent_linux.go Stop); systemd's control-group stop signals the same
// process. Neither path deletes a journal, the intent, the capture directory
// or the jail's files. The helper then exits with status 1 (recovery
// required), the abandon mode's accepted recovery-required-abandon close.
//
// For the shape that binds a LiveVMMForm (w3pp-e4 only) r4 therefore
// accepts, until its own helper stop, exactly that one process and what it
// holds, and nothing near it:
//
//   - the process: the bound PID with the bound start time (clock ticks since
//     boot, so the same PID on the same boot is the same process), every UID
//     and GID the bound runtime ID, the bound cgroup and command line, an
//     executable named firecracker whose bytes are the installation's pinned
//     Firecracker, and the running helper's main process as its parent;
//   - its network: the managed namespaces exactly [ac-persistent-<owner>] and
//     a host firewall of nftables lines only (the pool's table; no iptables
//     rule), whose line count plan records; the workspace drain verifier may
//     see exactly that one active, unreleased pool allocation
//     (serviceinstall.VerifyForwardingWorkspaceDrainedExceptHeld);
//   - its jail: the admitted special files may be held by the bound process
//     only (no other process has its root or working directory in the jail or
//     holds a jail device), and the sockets are not connect-probed while it
//     lives (a connect would reach the VMM's API).
//
// Apply re-checks the process before every changing step: the same identity
// until 02's intent, the same identity or gone while 02 runs, and gone after
// it (the unmodified process guard, verifyServiceGone's helper cgroup check,
// the full network absence and the idle special-file probe at every later
// step). Every other r4 rule is unchanged; the success path, w3c-f4 and
// w5-i2 bind no LiveVMMForm and refuse a live VMM as before.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
)

// LiveVMMForm is the one live source VMM an abandon shape accepts until r4's
// helper stop.
type LiveVMMForm struct {
	PID        int
	StartTicks uint64
	UID        uint32
	GID        uint32
	Cgroup     string
	Cmdline    []string
	// Netns is the session's network namespace; HeldClaim the persistent
	// network allocation it holds (the owner operation).
	Netns     string
	HeldClaim string
}

// LiveVMMManifest is what plan binds for the live VMM.
type LiveVMMManifest struct {
	PID        int           `json:"pid"`
	StartTicks uint64        `json:"start_ticks"`
	PPID       int           `json:"ppid"`
	UID        uint32        `json:"uid"`
	GID        uint32        `json:"gid"`
	Exe        string        `json:"exe"`
	ExeSHA256  string        `json:"exe_sha256"`
	Cgroup     string        `json:"cgroup"`
	Cmdline    []string      `json:"cmdline"`
	Netns      []string      `json:"managed_netns"`
	Firewall   FirewallState `json:"firewall"`
	HeldClaim  string        `json:"held_network_claim"`
	// HeldNetwork is the held allocation's host network that plan's
	// forwarding check exempted (forwardingPreparedAtPlan); 00 requires it
	// unchanged, and 02q and 03 run the unmodified check after 02.
	HeldNetwork *HeldNetwork `json:"held_network,omitempty"`
}

// liveVMMForm is the selected abandon shape's live VMM form, or nil.
func liveVMMForm() *LiveVMMForm {
	if a := m5Abandon(); a != nil {
		return a.LiveVMM
	}
	return nil
}

// heldClaim is the pool allocation the plan's drain may see held ("" when
// the shape binds no live VMM).
func heldClaim() string {
	if f := liveVMMForm(); f != nil {
		return f.HeldClaim
	}
	return ""
}

// managedNetns are the namespaces checkNetworkAbsence counts as managed.
func managedNetns(ns []string) []string {
	out := []string{}
	for _, n := range ns {
		if strings.HasPrefix(n, "ac") {
			out = append(out, n)
		}
	}
	return out
}

// liveVMMMatches is the per-process rule against the form and the planned
// parent and executable.
func liveVMMMatches(p Process, f *LiveVMMForm, ppid int) bool {
	if p.PID != f.PID || p.StartTicks != f.StartTicks || p.PPID != ppid || ppid <= 1 || p.Cgroup != f.Cgroup || !reflect.DeepEqual(p.Cmdline, f.Cmdline) ||
		filepath.Base(p.Exe) != "firecracker" || len(p.UIDs) != 4 || len(p.GIDs) != 4 {
		return false
	}
	for i := range p.UIDs {
		if p.UIDs[i] != f.UID || p.GIDs[i] != f.GID {
			return false
		}
	}
	return runtimeID(f.UID) && runtimeID(f.GID)
}

// findLiveVMM returns the bound process if it is in procs.
func findLiveVMM(procs []Process, f *LiveVMMForm) (Process, bool) {
	for _, p := range procs {
		if p.PID == f.PID {
			return p, true
		}
	}
	return Process{}, false
}

// liveVMMPlan binds the live VMM at plan and adds it to allowed: the process
// exactly in the form, child of the running helper, its executable the pinned
// Firecracker, and its network (namespaces, firewall) recorded.
func (e *Env) liveVMMPlan(ctx context.Context, m *Manifest, allowed map[int]uint64) error {
	f := liveVMMForm()
	if f == nil {
		return nil
	}
	if m.M5 == nil {
		return errors.New("live VMM form outside an M5 plan")
	}
	helper := m.Units[HelperUnit]
	if !running(helper) {
		return fmt.Errorf("refusing: the abandoned VMM's helper is not running (%s/%s); the live VMM form needs the helper that launched it", helper.ActiveState, helper.SubState)
	}
	procs, err := e.Host.Processes()
	if err != nil {
		return err
	}
	p, ok := findLiveVMM(procs, f)
	if !ok || !liveVMMMatches(p, f, helper.MainPID) {
		b, _ := json.Marshal(p)
		return fmt.Errorf("refusing: the abandoned source VMM is not the bound live process (pid %d, start %d, uid/gid %d, cgroup %s, parent the helper %d): %s", f.PID, f.StartTicks, f.UID, f.Cgroup, helper.MainPID, b)
	}
	sha, err := e.Host.ExeSHA256(p.PID)
	if err != nil || sha != FirecrackerSHA256 {
		return fmt.Errorf("refusing: the abandoned VMM's executable is not the installation's pinned Firecracker %s", FirecrackerSHA256)
	}
	ns, err := e.Host.Netns()
	if err != nil {
		return err
	}
	fw, err := e.Host.Firewall(ctx)
	if err != nil {
		return err
	}
	if got := managedNetns(ns); !reflect.DeepEqual(got, []string{f.Netns}) {
		return fmt.Errorf("refusing: the managed network namespaces are %v, not exactly the abandoned VMM's %s", got, f.Netns)
	}
	if fw.NftablesLines <= 0 || fw.IPv4Rules != 0 || fw.IPv6Rules != 0 {
		return fmt.Errorf("refusing: the host firewall is not the live pool allocation's nftables table alone: %+v", fw)
	}
	m.M5.LiveVMM = &LiveVMMManifest{PID: p.PID, StartTicks: p.StartTicks, PPID: p.PPID, UID: f.UID, GID: f.GID, Exe: p.Exe, ExeSHA256: sha, Cgroup: p.Cgroup,
		Cmdline: append([]string(nil), p.Cmdline...), Netns: []string{f.Netns}, Firewall: fw, HeldClaim: f.HeldClaim}
	allowed[p.PID] = p.StartTicks
	return nil
}

// liveVMMConsistent re-checks at apply what plan bound for the live VMM.
func liveVMMConsistent(x *M5Manifest) bool {
	f, l := liveVMMForm(), x.LiveVMM
	if (f == nil) != (l == nil) {
		return false
	}
	if f == nil {
		return true
	}
	p := Process{PID: l.PID, PPID: l.PPID, StartTicks: l.StartTicks, Exe: l.Exe, Cmdline: l.Cmdline, Cgroup: l.Cgroup,
		UIDs: []uint32{l.UID, l.UID, l.UID, l.UID}, GIDs: []uint32{l.GID, l.GID, l.GID, l.GID}}
	return liveVMMMatches(p, f, l.PPID) && l.UID == f.UID && l.GID == f.GID && l.ExeSHA256 == FirecrackerSHA256 && reflect.DeepEqual(l.Netns, []string{f.Netns}) &&
		l.Firewall.NftablesLines > 0 && l.Firewall.IPv4Rules == 0 && l.Firewall.IPv6Rules == 0 && l.HeldClaim == f.HeldClaim &&
		l.HeldNetwork != nil && heldNetworkMatches(*l.HeldNetwork, f)
}

// heldNetworkMatches is the per-field rule for the exempted held network:
// the form's claim and namespace, the product's names for the claim (the
// host link "acpo"+ID[:10], the table "acpn_"+ID[:12]), the pool's address
// plan for the slot, and recorded identities and digests.
func heldNetworkMatches(h HeldNetwork, f *LiveVMMForm) bool {
	if f == nil || len(f.HeldClaim) != 32 || h.Slot < 1 || h.Slot > 32 {
		return false
	}
	o := h.Slot * 4
	return h.ID == f.HeldClaim && h.Namespace == f.Netns && h.Namespace == "ac-persistent-"+f.HeldClaim &&
		h.HostLink == "acpo"+f.HeldClaim[:10] && h.HostTable == "acpn_"+f.HeldClaim[:12] && h.HostIfIndex > 0 &&
		h.HostAddress == fmt.Sprintf("10.253.0.%d/30", o+1) && h.GuestRoute == fmt.Sprintf("10.252.0.%d/30 via 10.253.0.%d", o, o+2) &&
		sha256Hex.MatchString(h.HostPolicySHA256) && sha256Hex.MatchString(h.NamespacePolicySHA256)
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// forwardingPreparedFor is the forwarding check while live is the planned
// live VMM (plan, 00): the held-network variant, whose result must be the
// form's allocation. With no live VMM it is the unmodified check.
func (e *Env) forwardingPreparedFor(ctx context.Context, live *LiveVMMManifest) (*HeldNetwork, error) {
	if live == nil {
		if err := e.Host.ForwardingPrepared(ctx); err != nil {
			return nil, fmt.Errorf("same-boot forwarding preparation not verified: %w", err)
		}
		return nil, nil
	}
	h, err := e.m5Host()
	if err != nil {
		return nil, err
	}
	b, err := h.ForwardingPreparedExceptHeld(ctx, live.HeldClaim)
	if err != nil {
		return nil, fmt.Errorf("same-boot forwarding preparation not verified (exempting only the abandoned VMM's held network %s until r4's helper stop): %w", live.HeldClaim, err)
	}
	if !heldNetworkMatches(b, liveVMMForm()) {
		j, _ := json.Marshal(b)
		return nil, fmt.Errorf("refusing: the exempted held network is not the abandoned VMM's allocation %s: %s", live.HeldClaim, j)
	}
	return &b, nil
}

// forwardingPreparedAtPlan runs plan's forwarding check and binds the
// exempted held network in the live VMM's manifest.
func (e *Env) forwardingPreparedAtPlan(ctx context.Context, m *Manifest) error {
	if m.M5 != nil && stagedClaim() != "" {
		return e.stagedForwardingAtPlan(ctx, m)
	}
	var live *LiveVMMManifest
	if m.M5 != nil {
		live = m.M5.LiveVMM
	}
	b, err := e.forwardingPreparedFor(ctx, live)
	if err != nil {
		return err
	}
	if live != nil {
		live.HeldNetwork = b
	}
	return nil
}

// recheckHeldForwarding is 00's re-run of plan's held-network forwarding
// check: the same allocation, the same host objects.
func (e *Env) recheckHeldForwarding(ctx context.Context, m *Manifest) error {
	if m.M5 == nil || m.M5.LiveVMM == nil {
		return nil
	}
	b, err := e.forwardingPreparedFor(ctx, m.M5.LiveVMM)
	if err != nil {
		return err
	}
	if m.M5.LiveVMM.HeldNetwork == nil || *b != *m.M5.LiveVMM.HeldNetwork {
		j, _ := json.Marshal(b)
		return fmt.Errorf("refusing: the abandoned VMM's held network changed since plan: %s", j)
	}
	return nil
}

// forwardingUnmodifiedAfterHelperStop is 02q's first check for the live
// shape: once r4's helper stop fenced the VMM and released its allocation,
// the unmodified forwarding check (no exemption) must hold before 02q moves
// anything; 03 runs it again after 02q.
func (e *Env) forwardingUnmodifiedAfterHelperStop(ctx context.Context, m *Manifest) error {
	if m.M5 == nil || (m.M5.LiveVMM == nil && m.M5.Transitioning == nil) {
		return nil
	}
	if err := e.Host.ForwardingPrepared(ctx); err != nil {
		return fmt.Errorf("same-boot forwarding preparation not verified after r4's helper stop (unmodified check, no exemption; nothing moved): %w", err)
	}
	return nil
}

// liveVMMGuard is the guard's live VMM rule. It returns the planned binding
// while the network allowance applies (nil once the helper stop completed),
// and adds the process to allowed while it lives as planned.
func (e *Env) liveVMMGuard(m *Manifest, mustBeStopped, stopping map[string]bool, allowed map[int]uint64) (*LiveVMMManifest, error) {
	e.liveHolder = 0
	if m.M5 == nil || m.M5.LiveVMM == nil || mustBeStopped[HelperUnit] {
		return nil, nil
	}
	l := m.M5.LiveVMM
	procs, err := e.Host.Processes()
	if err != nil {
		return nil, err
	}
	p, ok := findLiveVMM(procs, liveVMMForm())
	switch {
	case ok && p.StartTicks == l.StartTicks && p.PPID == l.PPID && liveVMMMatches(p, liveVMMForm(), l.PPID):
		if sha, err := e.Host.ExeSHA256(p.PID); err != nil || sha != l.ExeSHA256 {
			return nil, errors.New("refusing: the abandoned VMM's executable changed since plan")
		}
		allowed[p.PID] = p.StartTicks
		e.liveHolder = p.PID
	case !ok && stopping[HelperUnit]:
		// r4's helper stop fenced it.
	case !ok:
		return nil, fmt.Errorf("refusing: the abandoned source VMM %d ended before r4's helper stop (something stopped or restarted it since plan); stop and escalate", l.PID)
	default:
		b, _ := json.Marshal(p)
		return nil, fmt.Errorf("refusing: process %d is no longer the planned abandoned VMM: %s; stop and escalate", l.PID, b)
	}
	return l, nil
}

// checkNetworkAbsenceFor is checkNetworkAbsence with, while live is set, the
// planned VMM's namespace and firewall still accepted (each as planned or
// already gone: r4's helper stop removes them).
func (e *Env) checkNetworkAbsenceFor(ctx context.Context, live *LiveVMMManifest) error {
	if live == nil && e.stagedHeld != nil {
		// The w5ppp-i5 staged allocation until 02n (m5_abandon_staged.go).
		return e.checkStagedNetwork(ctx, e.stagedHeld)
	}
	if live == nil {
		return e.checkNetworkAbsence(ctx)
	}
	ns, err := e.Host.Netns()
	if err != nil {
		return err
	}
	if got := managedNetns(ns); len(got) != 0 && !reflect.DeepEqual(got, live.Netns) {
		return fmt.Errorf("managed network namespaces %v differ from the abandoned VMM's planned %v", got, live.Netns)
	}
	fw, err := e.Host.Firewall(ctx)
	if err != nil {
		return err
	}
	if fw != (FirewallState{}) && fw != live.Firewall {
		return fmt.Errorf("firewall rules differ from the abandoned VMM's planned table: %+v (plan %+v)", fw, live.Firewall)
	}
	return nil
}

// liveVMMDescription is the allowlist line of the live form ("" without one).
func liveVMMDescription() string {
	f := liveVMMForm()
	if f == nil {
		return ""
	}
	return fmt.Sprintf("binding: ABANDON %s live paused source VMM until r4's helper stop (02): pid %d start %d uid/gid %d/%d cgroup %s argv %q, executable firecracker = %s, parent the running helper; managed netns exactly [%s], host firewall nftables only (count bound at plan), the pool allocation %s held; forwarding check at plan and 00 without exactly that allocation's host link acpo%s (its recorded ifindex and alias, its IPv4 settings the default/ copy; the allocation's table, address and routes exactly the product's), unmodified at 02q and 03; jail specials held by it only; after 02 gone, with the network and the jail idle as for every other shape",
		m5Abandon().Name, f.PID, f.StartTicks, f.UID, f.GID, f.Cgroup, f.Cmdline, FirecrackerSHA256, f.Netns, f.HeldClaim, f.HeldClaim[:10])
}
