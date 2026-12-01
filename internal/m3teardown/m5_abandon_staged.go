package m3teardown

// The staged pool allocation and the empty runtime cgroup of the w5ppp-i5
// abandon shape (runbook M-D), and r4's step 02n.
//
// The W5‴ transition launch staged a pool allocation for the target (the
// restore setup: namespace, inner end and tap0, both nftables tables, the
// host end DOWN, no guest route) and created the runtime cgroup, then its
// spawn guard refused. Nothing in the product will release that allocation:
// the helper keeps no session for it, the drain verifier refuses an
// unreleased pool entry, and network-recover refuses any ac- namespace
// before it rolls anything back (serviceinstall, verified at the current
// code: TestStagedAllocationRefusedByTheUnmodifiedDrainAndRecover,
// TestForwardingResidueRefusesTheStagedNamespace). So r4, like M-C's live
// VMM form, binds the thing exactly at plan, re-checks it before every
// changing step, and lets only its own steps change it:
//
//   - plan and 00: the forwarding check without exactly that allocation's
//     host end (serviceinstall.VerifyIPv4ForwardingPreparedExceptStaged:
//     the product's closed-stage kernel proof, then the boot's forwarding
//     record without that link), the workspace drain with exactly that one
//     staged entry (VerifyForwardingWorkspaceDrainedExceptStaged), the
//     managed namespaces exactly [ac-persistent-<op>] and a firewall of
//     nftables lines only (the two tables), and the runtime cgroup present,
//     empty, at its inode;
//   - 02 (the helper stop): nothing to kill. The helper's shutdown sees the
//     unsettled transition projection and exits with status 1, the only
//     accepted close for this shape; systemd's control-group stop removes
//     the empty runtime cgroup with the unit's (verifyServiceGone);
//   - 02n: after the helper and node stops, the release of exactly the
//     planned allocation with the product's own Close (identity checks
//     before every delete, the released record) and the namespace deletion
//     (serviceinstall.ReleaseAbandonedStagedNetwork); then no managed
//     namespace, no firewall rule, the runtime cgroup gone and the unmodified
//     forwarding check. A rerun after its completion record only re-verifies;
//     a partial state refuses (escalate);
//   - 02q, 03 and later: the unmodified rules, as on the success path.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
)

const stepStagedRelease = "02n-abandon-staged-network-release"

// StagedNetwork is the staged allocation as the product reports it
// (hostruntime.StagedPersistentNetwork), bound in the manifest.
type StagedNetwork struct {
	ID                    string `json:"id"`
	Namespace             string `json:"namespace"`
	Slot                  int    `json:"slot"`
	Owner                 string `json:"owner"`
	HostLink              string `json:"host_link"`
	HostIfIndex           int    `json:"host_ifindex"`
	HostAddress           string `json:"host_address"`
	HostTable             string `json:"host_table"`
	InnerIfIndex          int    `json:"inner_ifindex"`
	TapIfIndex            int    `json:"tap_ifindex"`
	TapMAC                string `json:"tap_mac"`
	NamespaceDevice       uint64 `json:"namespace_device"`
	NamespaceInode        uint64 `json:"namespace_inode"`
	HostPolicySHA256      string `json:"host_policy_sha256"`
	NamespacePolicySHA256 string `json:"namespace_policy_sha256"`
	ClaimSHA256           string `json:"claim_sha256"`
}

// stagedNetworkMatches is the per-field rule: the claim's names as the
// product derives them, the pool's address plan for the slot, recorded
// identities and digests.
func stagedNetworkMatches(s StagedNetwork, op string) bool {
	if len(op) != 32 || s.Slot < 1 || s.Slot > 32 {
		return false
	}
	return s.ID == op && s.Namespace == "ac-persistent-"+op && s.HostLink == "acpo"+op[:10] && s.HostTable == "acpn_"+op[:12] &&
		s.HostAddress == fmt.Sprintf("10.253.0.%d/30", s.Slot*4+1) && s.HostIfIndex > 0 && s.InnerIfIndex > 0 && s.TapIfIndex > 0 && s.InnerIfIndex != s.TapIfIndex &&
		s.NamespaceDevice > 0 && s.NamespaceInode > 0 && sha256Hex.MatchString(s.HostPolicySHA256) && sha256Hex.MatchString(s.NamespacePolicySHA256) &&
		sha256Hex.MatchString(s.ClaimSHA256) && sha256Hex.MatchString(s.Owner)
}

// stagedClaim is the selected shape's staged claim ("" for every other
// shape).
func stagedClaim() string {
	if a := m5Abandon(); a != nil && a.Kind == AbandonTransitioning && a.Launch != nil {
		return a.Launch.Op
	}
	return ""
}

// stagedForwardingAtPlan is plan's forwarding check for the transitioning
// shape: it binds the staged allocation and its host objects.
func (e *Env) stagedForwardingAtPlan(ctx context.Context, m *Manifest) error {
	op := stagedClaim()
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	s, err := h.ForwardingPreparedExceptStaged(ctx, op)
	if err != nil {
		return fmt.Errorf("same-boot forwarding preparation not verified (exempting only the abandoned transition's staged network %s until r4's 02n): %w", op, err)
	}
	if !stagedNetworkMatches(s, op) {
		j, _ := json.Marshal(s)
		return fmt.Errorf("refusing: the exempted staged network is not the abandoned transition's allocation %s: %s", op, j)
	}
	ns, err := e.Host.Netns()
	if err != nil {
		return err
	}
	if got := managedNetns(ns); !reflect.DeepEqual(got, []string{s.Namespace}) {
		return fmt.Errorf("refusing: the managed network namespaces are %v, not exactly the staged allocation's %s", got, s.Namespace)
	}
	fw, err := e.Host.Firewall(ctx)
	if err != nil {
		return err
	}
	if fw.NftablesLines <= 0 || fw.IPv4Rules != 0 || fw.IPv6Rules != 0 {
		return fmt.Errorf("refusing: the host firewall is not the staged allocation's nftables table alone: %+v", fw)
	}
	m.M5.Transitioning = &TransitioningManifest{Staged: s, Netns: []string{s.Namespace}, Firewall: fw}
	e.stagedHeld = &stagedAllowance{netns: []string{s.Namespace}, fw: fw}
	return nil
}

// recheckStagedForwarding is 00's re-run of plan's staged forwarding check:
// the same allocation, the same host objects.
func (e *Env) recheckStagedForwarding(ctx context.Context, m *Manifest) error {
	if m.M5 == nil || m.M5.Transitioning == nil {
		return nil
	}
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	s, err := h.ForwardingPreparedExceptStaged(ctx, stagedClaim())
	if err != nil {
		return fmt.Errorf("same-boot forwarding preparation not verified (exempting only the staged network %s): %w", stagedClaim(), err)
	}
	if s != m.M5.Transitioning.Staged {
		j, _ := json.Marshal(s)
		return fmt.Errorf("refusing: the abandoned transition's staged network changed since plan: %s", j)
	}
	return nil
}

// stagedAllowance is the staged allocation's host objects a guard accepts:
// exactly the planned ones before 02n, a subset while 02n runs (its own
// release removes them), none after.
type stagedAllowance struct {
	netns  []string
	fw     FirewallState
	subset bool
}

// setStagedAllowance sets the guard's allowance from 02n's records.
func (e *Env) setStagedAllowance(m *Manifest, sha string) error {
	e.stagedHeld = nil
	if m.M5 == nil || m.M5.Transitioning == nil {
		return nil
	}
	done, _, err := e.readStep(stepStagedRelease, "done", sha)
	if err != nil || done {
		return err
	}
	intent, _, err := e.readStep(stepStagedRelease, "intent", sha)
	if err != nil {
		return err
	}
	t := m.M5.Transitioning
	e.stagedHeld = &stagedAllowance{netns: t.Netns, fw: t.Firewall, subset: intent}
	return nil
}

// checkStagedNetwork is checkNetworkAbsence with the allowance.
func (e *Env) checkStagedNetwork(ctx context.Context, s *stagedAllowance) error {
	ns, err := e.Host.Netns()
	if err != nil {
		return err
	}
	got := managedNetns(ns)
	fw, err := e.Host.Firewall(ctx)
	if err != nil {
		return err
	}
	if s.subset {
		for _, n := range got {
			if !stringIn(s.netns, n) {
				return fmt.Errorf("managed network namespace %s is not the staged allocation's", n)
			}
		}
		if fw.IPv4Rules != 0 || fw.IPv6Rules != 0 || fw.NftablesLines > s.fw.NftablesLines {
			return fmt.Errorf("firewall rules beyond the staged allocation's planned table: %+v (plan %+v)", fw, s.fw)
		}
		return nil
	}
	if !reflect.DeepEqual(got, s.netns) {
		return fmt.Errorf("managed network namespaces %v differ from the staged allocation's planned %v", got, s.netns)
	}
	if fw != s.fw {
		return fmt.Errorf("firewall rules differ from the staged allocation's planned tables: %+v (plan %+v)", fw, s.fw)
	}
	return nil
}

func stringIn(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// transitioningGuard is the guard's runtime cgroup rule: present, empty, at
// its inode until the helper stop began; after the helper stop completed,
// verifyServiceGone's unit cgroup check (and 02n) require it gone.
func (e *Env) transitioningGuard(ctx context.Context, m *Manifest, sha string) error {
	a := m5Abandon()
	if a == nil || a.Kind != AbandonTransitioning || m.M5 == nil || m.M5.Transitioning == nil {
		return nil
	}
	stopping, err := e.stoppingUnits(sha)
	if err != nil {
		return err
	}
	if stopping[HelperUnit] {
		return nil
	}
	cg, err := e.runtimeCgroupAsPlanned(ctx, a)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(cg, m.M5.Transitioning.RuntimeCgroup) {
		return errors.New("refusing: the transition's runtime cgroup changed since plan")
	}
	return nil
}

type stagedReleaseRecord struct {
	Released      string        `json:"released"`
	Staged        StagedNetwork `json:"staged_network"`
	RuntimeCgroup string        `json:"runtime_cgroup_absent"`
}

// stepStagedReleaseRun (02n) releases the planned staged allocation after
// the node and helper stops and before 02q.
func (e *Env) stepStagedReleaseRun(ctx context.Context, m *Manifest, sha string) error {
	if m.M5 == nil || m.M5.Transitioning == nil {
		return nil
	}
	t := m.M5.Transitioning
	op := stagedClaim()
	h, err := e.m5Host()
	if err != nil {
		return err
	}
	verify := func() error {
		if err := e.checkNetworkAbsence(ctx); err != nil {
			return fmt.Errorf("after the staged release: %w", err)
		}
		cg, err := h.RuntimeCgroup(ctx, t.RuntimeCgroup.Path)
		if err != nil {
			return err
		}
		if cg.Exists {
			return fmt.Errorf("the transition's runtime cgroup %s remains after the helper stop", t.RuntimeCgroup.Path)
		}
		if err := e.Host.ForwardingPrepared(ctx); err != nil {
			return fmt.Errorf("same-boot forwarding preparation not verified after the staged release (unmodified check, no exemption): %w", err)
		}
		return nil
	}
	if ok, _, err := e.readStep(stepStagedRelease, "done", sha); err != nil || ok {
		if err != nil {
			return err
		}
		// Re-verify only while the next step has not moved anything.
		if moved, _, err := e.readStep(stepQuarantine, "intent", sha); err != nil || moved {
			return err
		}
		return verify()
	}
	if err := e.requireDone(sha, stopStepFor(NodeUnit), stopStepFor(HelperUnit)); err != nil {
		return err
	}
	if err := e.guardStep(ctx, m, sha, nil); err != nil {
		return err
	}
	for _, u := range []string{NodeUnit, HelperUnit} {
		if _, err := e.unitIs(ctx, u, func(s UnitState) bool { return loadedFrom(u)(s) && stopped(s) }); err != nil {
			return err
		}
	}
	intent, _, err := e.readStep(stepStagedRelease, "intent", sha)
	if err != nil {
		return err
	}
	if !intent {
		if err = e.writeStep(stepStagedRelease, "intent", sha, map[string]any{"staged_network": t.Staged}, true); err != nil {
			return err
		}
	}
	if err = h.ReleaseStagedNetwork(ctx, op, t.Staged); err != nil {
		return fmt.Errorf("release of the staged network %s: %w; stop and escalate (nothing moved)", op, err)
	}
	if err = e.fault("staged-release:after-release"); err != nil {
		return err
	}
	if err = verify(); err != nil {
		return err
	}
	return e.writeStep(stepStagedRelease, "done", sha, stagedReleaseRecord{Released: op, Staged: t.Staged, RuntimeCgroup: t.RuntimeCgroup.Path}, false)
}

// stagedDescription is the allowlist line of the staged allocation ("" for
// every other shape).
func stagedDescription() string {
	op := stagedClaim()
	if op == "" {
		return ""
	}
	return fmt.Sprintf("binding: ABANDON %s staged pool allocation %s until 02n: forwarding check at plan and 00 without exactly its host end acpo%s (DOWN, its recorded ifindex and alias, its IPv4 settings the default/ copy; the product's closed-stage proof of the namespace, inner end, tap0, both tables and routes), the workspace drain with exactly that one staged entry, managed netns exactly [ac-persistent-%s], host firewall nftables only (count bound at plan); 02n releases it with the product's Close and deletes the namespace after the helper stop; unmodified checks from 02n on",
		m5Abandon().Name, op, op[:10], op)
}
