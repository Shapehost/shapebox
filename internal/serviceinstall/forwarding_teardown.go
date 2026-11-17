package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
)

// Read-only teardown verifiers. None of these create files, take the
// installation lock or write sysctls; they expose the existing same-boot
// forwarding journal and runtime-drain checks to reviewed teardown tooling.

// VerifyIPv4ForwardingPrepared verifies that the current boot holds exactly the
// completed preparation journal and the live forwarding state equals it.
func VerifyIPv4ForwardingPrepared(ctx context.Context, path string) error {
	return verifyForwardingCompletion(ctx, path)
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
