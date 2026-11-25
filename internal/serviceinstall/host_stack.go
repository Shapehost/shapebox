package serviceinstall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/hoststack"
)

// CKP-22 host-stack sanction (vmctl node host-stack-sanction). It records the
// host stack the installed runtime profile observes now as the sanctioned
// baseline the node agent compares every heartbeat against. It is the only
// writer of the baseline.
//
// Confirming an unchanged baseline writes nothing and needs no drain. Every
// write (first arming, a changed stack, or an unreadable baseline) runs the
// installer's own upgrade preflight first: it is refused while the runtime
// workspace still holds a suspended RAM checkpoint or any undrained state, so
// the command never declares a stack sanctioned under a checkpoint that was
// captured on another one. First arming is no exception: a checkpoint
// captured on stack A before an unrecorded change to B would otherwise be
// blessed by a B baseline, and its resume would again end in the generation
// refusal and the refusal probe (resume_refused) the guard exists to avoid.
// The stack is observed again after the drain check and must be unchanged;
// a checkpoint captured after that check is captured on the recorded stack
// (on a replacement the guard already refuses new suspensions). Nothing here
// deletes or alters a checkpoint.

// HostStackSanction is the command's receipt.
type HostStackSanction struct {
	Version int `json:"version"`
	// Status is "armed" (no baseline existed), "unchanged" (the baseline
	// already equals the observed stack; nothing was written) or
	// "replaced".
	Status              string    `json:"status"`
	BaselinePath        string    `json:"baseline_path"`
	StackSHA256         string    `json:"stack_sha256"`
	PreviousStackSHA256 string    `json:"previous_stack_sha256,omitempty"`
	ChangedFields       []string  `json:"changed_fields"`
	SanctionedAt        time.Time `json:"sanctioned_at"`
}

const (
	sanctionArmed     = "armed"
	sanctionUnchanged = "unchanged"
	sanctionReplaced  = "replaced"
)

// ErrHostStackGuardUnavailable means the installation has no automatic
// qualification profile, so the node agent does not run the guard.
var ErrHostStackGuardUnavailable = errors.New("host stack guard requires an installation with automatic qualification")

// decideSanction is the pure decision. A baseline read error is never
// treated as "no baseline": it needs the drain check like a changed stack.
func decideSanction(existing *hoststack.Baseline, readErr error, current hoststack.Stack) (string, []string) {
	switch {
	case readErr != nil:
		return sanctionReplaced, []string{}
	case existing == nil:
		return sanctionArmed, []string{}
	case existing.StackSHA256 == current.SHA256():
		return sanctionUnchanged, []string{}
	}
	return sanctionReplaced, existing.Stack.ChangedFields(current)
}

// sanctionHostStack applies the decision. observe, drained and write are the
// host operations, injected so the rules are testable without root.
func sanctionHostStack(ctx context.Context, path string, owner int, now time.Time, observe func(context.Context) (hoststack.Stack, error), drained func(context.Context) error, write func(string, hoststack.Baseline) error) (HostStackSanction, error) {
	r := HostStackSanction{Version: 1, BaselinePath: path, ChangedFields: []string{}}
	current, e := observe(ctx)
	if e != nil {
		return r, fmt.Errorf("host stack observation: %w", e)
	}
	if !current.Valid() {
		return r, errors.New("invalid host stack observation")
	}
	existing, readErr := hoststack.ReadBaseline(path, owner)
	status, changed := decideSanction(existing, readErr, current)
	r.Status, r.StackSHA256, r.ChangedFields = status, current.SHA256(), changed
	if existing != nil {
		r.PreviousStackSHA256 = existing.StackSHA256
	}
	if status == sanctionUnchanged {
		r.SanctionedAt = existing.SanctionedAt
		return r, nil
	}
	if e = drained(ctx); e != nil {
		return r, fmt.Errorf("host stack sanction refused: %w", e)
	}
	// The stack the drain check covered is the one recorded.
	again, e := observe(ctx)
	if e != nil {
		return r, fmt.Errorf("host stack observation: %w", e)
	}
	if again != current {
		return r, errors.New("host stack changed during the sanction; nothing written")
	}
	b, e := hoststack.NewBaseline(current, now)
	if e != nil {
		return r, e
	}
	if e = ctx.Err(); e != nil {
		return r, e
	}
	if e = write(path, b); e != nil {
		return r, e
	}
	// Read back exactly what the node agent will read.
	back, e := hoststack.ReadBaseline(path, owner)
	if e != nil || back == nil || back.StackSHA256 != b.StackSHA256 {
		return r, errors.New("host stack baseline read-back mismatch")
	}
	r.SanctionedAt = b.SanctionedAt
	return r, nil
}

// SanctionHostStack records the installed node's current host stack as its
// sanctioned baseline. It is a local root operation on the node host.
func SanctionHostStack(ctx context.Context, p Plan) (HostStackSanction, error) {
	var r HostStackSanction
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return r, errors.New("Linux root required")
	}
	if e := ValidatePlan(p); e != nil {
		return r, e
	}
	if !p.AutomaticQualification || p.SmokeProfile == nil {
		return r, ErrHostStackGuardUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	// The installer's lock: no install runs concurrently.
	lock, e := lockData(p.Config.Installer.DataDir)
	if e != nil {
		return r, e
	}
	defer lock.Close()
	installed := configRoot + "/smoke-profile.json"
	if _, e = readPinned(Pin{Path: installed, SHA256: p.SmokeProfile.SHA256}, maxJSON); e != nil {
		return r, errors.New("installed qualification profile differs from the plan")
	}
	profile, e := hostruntime.LoadProfileForInspection(installed)
	if e != nil {
		return r, e
	}
	state := filepath.Join(p.Config.Installer.DataDir, "service-agent")
	info, e := os.Lstat(state)
	if e != nil {
		return r, e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 || st.Uid != UID || st.Gid != GID {
		return r, errors.New("node agent state directory identity rejected")
	}
	return sanctionHostStack(ctx, filepath.Join(state, hoststack.BaselineFileName), int(UID), time.Now(),
		func(ctx context.Context) (hoststack.Stack, error) { return hostruntime.ObserveHostStack(ctx, profile) },
		func(ctx context.Context) error { return runtimeUpgradePreflight(ctx, profile.Workspace) },
		func(path string, b hoststack.Baseline) error {
			return hoststack.WriteBaseline(path, b, int(UID), int(GID))
		})
}
