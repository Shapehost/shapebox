package serviceinstall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// Read-only teardown verifiers. None of these create files, take the
// installation lock or write sysctls; they expose the existing same-boot
// forwarding journal and runtime-drain checks to reviewed teardown tooling.

// VerifyIPv4ForwardingPrepared verifies that the current boot holds exactly the
// completed preparation journal and the live forwarding state equals it.
func VerifyIPv4ForwardingPrepared(ctx context.Context, path string) error {
	return verifyForwardingCompletion(ctx, path)
}

// VerifyIPv4ForwardingPreparedExceptHeld is VerifyIPv4ForwardingPrepared
// while exactly one persistent network allocation, held, is still live (the
// M5 r4 abandon mode w3pp-e4 at plan, whose abandoned source VMM still runs,
// paused, until the teardown's helper stop). First it proves, read-only, that
// the host's pool and network objects are exactly that allocation's as the
// product created them (hostruntime.InspectHeldPersistentNetwork); then it
// compares the live forwarding state with the boot's completion record
// without exactly that allocation's host link and its IPv4 settings, which
// must be the kernel's default/ copy (withoutHeldLink). Every other
// difference refuses, naming the first differing object. Read-only: no lock,
// no file, no sysctl or netlink write, no nft change. The teardown runs the
// unmodified VerifyIPv4ForwardingPrepared after its helper stop.
func VerifyIPv4ForwardingPreparedExceptHeld(ctx context.Context, path, held string) (hostruntime.HeldPersistentNetwork, error) {
	if !heldClaimID.MatchString(held) {
		return hostruntime.HeldPersistentNetwork{}, errors.New("held network claim must be 32 lowercase hex digits")
	}
	return forwardingPreparedExceptHeld(ctx, path, held)
}

// VerifyIPv4ForwardingRolledBack verifies a completed same-boot rollback: the
// four journal records bind the installed network configuration and the live
// forwarding state equals the recorded pre-installation snapshot.
func VerifyIPv4ForwardingRolledBack(ctx context.Context, path string) (ForwardingSnapshot, error) {
	c, sha, e := loadNetworkConfig(path)
	if e != nil {
		return ForwardingSnapshot{}, e
	}
	io, e := newForwardingIO()
	if e != nil {
		return ForwardingSnapshot{}, e
	}
	now, e := io.Observe(ctx)
	if e != nil {
		return ForwardingSnapshot{}, e
	}
	if e = verifyRolledBackJournal(filepath.Join(c.DataDir, "service-network", now.BootID), sha, now); e != nil {
		return ForwardingSnapshot{}, e
	}
	return now, nil
}

// ObserveIPv4Forwarding returns the live bounded forwarding snapshot.
func ObserveIPv4Forwarding(ctx context.Context) (ForwardingSnapshot, error) {
	io, e := newForwardingIO()
	if e != nil {
		return ForwardingSnapshot{}, e
	}
	return io.Observe(ctx)
}

// VerifyForwardingRuntimeDrained runs the conservative runtime drain verifier
// used by forwarding recovery, including ordinary-cleanup checkpoint history.
func VerifyForwardingRuntimeDrained(ctx context.Context) error {
	return forwardingRuntimeDrained(ctx)
}

// VerifyForwardingWorkspaceDrained runs only the installed-workspace and
// checkpoint-history half of the drain verifier (no cgroup inspection), so a
// teardown plan can verify it while the recovery helper is still serving.
func VerifyForwardingWorkspaceDrained(ctx context.Context) error {
	return forwardingWorkspaceDrained(ctx)
}

// VerifyForwardingWorkspaceDrainedExcept is VerifyForwardingWorkspaceDrained
// over the workspace without the exact fleet entries in skip: an owner
// directory ("fleet/<32 hex>") or a routing record ("fleet/<32 hex>.json").
// It exists for one reviewed lab teardown (the M5 r4 abandon mode), which
// moves exactly those entries out of the workspace before the unmodified
// verifier and network-recover run; it is read-only and never a substitute
// for the full verifier. Each skipped path must exist.
func VerifyForwardingWorkspaceDrainedExcept(ctx context.Context, skip []string) error {
	return forwardingWorkspaceDrainedExcept(ctx, skip)
}

// VerifyForwardingWorkspaceDrainedExceptHeld is
// VerifyForwardingWorkspaceDrainedExcept where, in addition, the persistent
// network pool may hold exactly one unreleased allocation, held, still active
// for a live session (hostruntime.VerifyReleasedPersistentNetworkHistoryExcept).
// It exists for the M5 r4 abandon mode w3pp-e4 only, whose abandoned source
// VMM still runs, paused, at plan; that teardown runs the unmodified verifier
// after the helper's stop released the claim. Read-only.
func VerifyForwardingWorkspaceDrainedExceptHeld(ctx context.Context, skip []string, held string) error {
	if !heldClaimID.MatchString(held) {
		return errAbandonedFleetPaths
	}
	return forwardingWorkspaceDrainedExceptHeld(ctx, skip, held)
}

var errAbandonedFleetPaths = errors.New("exempted workspace paths must be 1 to 8 distinct fleet/<id> or fleet/<id>.json entries")

var abandonedFleetPath = regexp.MustCompile(`^fleet/[0-9a-f]{32}(\.json)?$`)

// heldClaimID is the one live network allocation a held-claim drain admits.
var heldClaimID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// abandonedFleetPaths validates the skip list: 1 to 8 distinct fleet entries.
func abandonedFleetPaths(skip []string) (map[string]bool, error) {
	if len(skip) == 0 || len(skip) > 8 {
		return nil, errAbandonedFleetPaths
	}
	out := map[string]bool{}
	for _, p := range skip {
		if !abandonedFleetPath.MatchString(p) || out[p] {
			return nil, errAbandonedFleetPaths
		}
		out[p] = true
	}
	return out, nil
}

func verifyRolledBackJournal(dir, sha string, now ForwardingSnapshot) error {
	if e := rootPath(dir, true); e != nil {
		return e
	}
	st, e := os.Stat(dir)
	if e != nil || st.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 4 {
		return ErrRecoveryRequired
	}
	for _, v := range entries {
		switch v.Name() {
		case "intent.json", "complete.json", "rollback.json", "rolled-back.json":
		default:
			return ErrRecoveryRequired
		}
	}
	read := func(name string) ([]byte, error) {
		return readForwardingPrivate(filepath.Join(dir, name), 1<<20)
	}
	var intent networkIntent
	var done networkCompletion
	var rollback struct {
		Version      int    `json:"version"`
		ConfigSHA256 string `json:"config_sha256"`
	}
	for name, out := range map[string]any{"intent.json": &intent, "complete.json": &done, "rollback.json": &rollback} {
		b, e := read(name)
		if e != nil || decode(b, out) != nil {
			return ErrRecoveryRequired
		}
	}
	rolled, e := read("rolled-back.json")
	if e != nil || string(rolled) != "{\"version\":1}\n" {
		return ErrRecoveryRequired
	}
	if intent.Version != 1 || done.Version != 1 || rollback.Version != 1 || intent.ConfigSHA256 != sha || done.ConfigSHA256 != sha || rollback.ConfigSHA256 != sha {
		return ErrRecoveryRequired
	}
	if !validForwardingSnapshot(intent.Before) || intent.Before.BootID != now.BootID || !reflect.DeepEqual(done.After, forwardingTarget(intent.Before)) || !reflect.DeepEqual(now, intent.Before) {
		return ErrRecoveryRequired
	}
	return nil
}

// VerifyForwardingRuntimeDrainedExceptHeld is VerifyForwardingRuntimeDrained
// whose workspace half is VerifyForwardingWorkspaceDrainedExceptHeld: the
// runtime cgroups and owned namespaces are checked unchanged; the workspace
// walk leaves out exactly the fleet entries in skip, and the pool records may
// hold exactly the one unreleased allocation held. It exists for the M5 r4
// abandon mode w3pp-e4-cold only: after a host reboot the abandoned
// session's claim is still recorded active (the helper that would release it
// never ran on the new boot) while its kernel objects died with the old
// boot, and the lab filesystem is mounted read-only, so the teardown cannot
// move the abandoned owner out of the workspace first. Read-only.
func VerifyForwardingRuntimeDrainedExceptHeld(ctx context.Context, skip []string, held string) error {
	if !heldClaimID.MatchString(held) {
		return errAbandonedFleetPaths
	}
	return forwardingRuntimeDrainedExceptHeld(ctx, skip, held)
}

// VerifyIPv4ForwardingNotPreparedAfterReboot is the post-reboot form of
// VerifyIPv4ForwardingPrepared for the M5 r4 abandon mode w3pp-e4-cold. The
// owned forwarding preparation is per boot: the network unit's
// network-prepare writes service-network/<boot>/intent.json, enables
// forwarding and writes complete.json (networkTransaction), and its recovery
// rolls back only a same-boot transaction and refuses when the current boot
// has no journal directory (networkTransaction with recover). After a reboot
// on which the unit never ran, neither can hold: there is no current-boot
// journal and the kernel booted with its own sysctl defaults. What can be
// proven instead, read-only, is that the preparation is not in effect and
// that the state network-recover would restore already holds:
//
//   - the boot is not installBoot (the host rebooted since the installation);
//   - service-network holds exactly the installBoot directory: no directory
//     for this boot (network-prepare never ran on it) and no other;
//   - that directory holds exactly one completed preparation of the
//     installed configuration (intent.json and complete.json, both binding
//     its digest, After = forwardingTarget(Before), Before of installBoot) and
//     no rollback record;
//   - the live snapshot equals the recorded pre-preparation snapshot Before
//     (what restoreForwarding's last comparison requires) in every IPv4
//     setting and in the set of interface names. The boot ID, kernel release,
//     namespace identity and the interface indexes are per-boot identities
//     and are taken from the live snapshot, which the caller binds and
//     compares at every later step.
//
// The first differing object is named. It takes no lock, creates no file and
// writes no sysctl.
func VerifyIPv4ForwardingNotPreparedAfterReboot(ctx context.Context, path, installBoot string) (ForwardingSnapshot, error) {
	c, sha, e := loadNetworkConfig(path)
	if e != nil {
		return ForwardingSnapshot{}, e
	}
	io, e := newForwardingIO()
	if e != nil {
		return ForwardingSnapshot{}, e
	}
	now, e := io.Observe(ctx)
	if e != nil {
		return ForwardingSnapshot{}, e
	}
	if e = verifyForwardingNotPreparedAfterReboot(filepath.Join(c.DataDir, "service-network"), sha, installBoot, now); e != nil {
		return ForwardingSnapshot{}, e
	}
	return now, nil
}

func verifyForwardingNotPreparedAfterReboot(root, sha, installBoot string, now ForwardingSnapshot) error {
	if !bootPattern.MatchString(installBoot) || !validForwardingSnapshot(now) {
		return fmt.Errorf("%w: invalid installation boot or live forwarding snapshot", ErrRecoveryRequired)
	}
	if now.BootID == installBoot {
		return fmt.Errorf("%w: the host is still on the installation boot %s; the post-reboot forwarding check applies only after a reboot", ErrRecoveryRequired, installBoot)
	}
	if e := rootPath(root, true); e != nil {
		return e
	}
	if st, e := os.Stat(root); e != nil || st.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	entries, e := os.ReadDir(root)
	if e != nil {
		return e
	}
	for _, v := range entries {
		switch {
		case v.Name() == now.BootID:
			return fmt.Errorf("%w: %s/%s exists: the owned forwarding preparation ran on this boot", ErrRecoveryRequired, root, now.BootID)
		case v.Name() != installBoot || !v.IsDir():
			return fmt.Errorf("%w: unexpected forwarding journal entry %s/%s", ErrRecoveryRequired, root, v.Name())
		}
	}
	if len(entries) != 1 {
		return fmt.Errorf("%w: %s does not hold exactly the installation boot's forwarding journal", ErrRecoveryRequired, root)
	}
	dir := filepath.Join(root, installBoot)
	if e = rootPath(dir, true); e != nil {
		return e
	}
	if st, e := os.Stat(dir); e != nil || st.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	list, e := os.ReadDir(dir)
	if e != nil || len(list) != 2 {
		return fmt.Errorf("%w: the installation boot's forwarding journal %s is not exactly intent.json and complete.json (a rollback record means another state)", ErrRecoveryRequired, dir)
	}
	for _, v := range list {
		if v.Name() != "intent.json" && v.Name() != "complete.json" {
			return fmt.Errorf("%w: unexpected forwarding journal record %s/%s", ErrRecoveryRequired, dir, v.Name())
		}
	}
	read := func(name string, value any) error {
		b, e := readForwardingPrivate(filepath.Join(dir, name), 1<<20)
		if e != nil {
			return e
		}
		return decode(b, value)
	}
	var intent networkIntent
	var done networkCompletion
	if read("intent.json", &intent) != nil || read("complete.json", &done) != nil || intent.Version != 1 || done.Version != 1 || intent.ConfigSHA256 != sha || done.ConfigSHA256 != sha ||
		!validForwardingSnapshot(intent.Before) || intent.Before.BootID != installBoot || !reflect.DeepEqual(done.After, forwardingTarget(intent.Before)) {
		return fmt.Errorf("%w: the installation boot's forwarding journal %s is not one completed preparation of this configuration", ErrRecoveryRequired, dir)
	}
	if d := forwardingDifference(rebootedBefore(intent.Before, now), now); d != "" {
		return fmt.Errorf("%w: the live forwarding state is not the installation's recorded pre-preparation state (%s/intent.json before), first at %s", ErrRecoveryRequired, dir, d)
	}
	return nil
}

// rebootedBefore is the recorded pre-preparation snapshot before with the
// live boot's per-boot identities: the boot ID, kernel release and namespace
// identity of now, and now's index for every interface name both hold (a name
// in only one of them still differs, as forwardingDifference names it).
func rebootedBefore(before, now ForwardingSnapshot) ForwardingSnapshot {
	out := ForwardingSnapshot{BootID: now.BootID, Kernel: now.Kernel, Namespace: now.Namespace, Interfaces: map[string]int{}, Values: map[string]int{}}
	for name, index := range before.Interfaces {
		if live, ok := now.Interfaces[name]; ok {
			index = live
		}
		out.Interfaces[name] = index
	}
	for k, v := range before.Values {
		out.Values[k] = v
	}
	return out
}
