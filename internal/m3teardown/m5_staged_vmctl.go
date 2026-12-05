package m3teardown

import (
	"errors"
	"fmt"
	"path/filepath"
)

// The step-03 vmctl staged beside r4 (runbook "W6 resume after the M.3 drain
// refusal", diagnosis #937 §4 item 3 (i)).
//
// Step 03 rolls back the owned forwarding with `vmctl node network-recover`.
// That command runs the transition-cleaned drain verifier
// (forwardingRuntimeDrained -> VerifyTransitionCleanedCheckpointHistory)
// before it touches a sysctl. The installed vmctl of release A5 (REV_S5
// 209328d6) carries the same bug that refused r4's W6 plan (the typed pin's
// publication read), and the release is frozen. So for an installation with
// M5Spec.StagedVMCTL, step 03 runs a vmctl built from the same reviewed merge
// as r4 instead. The pin PR stages it at the fixed path StagedVMCTL
// (teardown-stage.sh WHAT=vmctl, root 0500 single-link). plan takes its
// SHA-256 (--vmctl-sha256; teardown-run.sh passes VMCTL_SHA), refuses unless
// the file at that exact path has that digest, and binds the file's full
// record in the manifest (m5.network_recover_vmctl). apply re-verifies the
// same record before the intent and before every run, and executes that path
// only. The installed vmctl stays pinned and verified exactly as before; it
// is archived with the release, but step 03 never executes it.
//
// network-recover reads only lab02's files (network.json, the forwarding
// journal, the workspace); no installed release path or digest is an input
// of it, so a vmctl from a later merge rolls back the same transaction.

// stagedVMCTLName is the staged vmctl's path inside the stage, beside the r4
// binary (teardown-r4/lab-m5-teardown).
const stagedVMCTLName = "teardown-r4/vmctl"

// StagedVMCTL is the selected installation's staged step-03 vmctl, "" when
// step 03 runs the installed VMCTL (every installation before the W6 resume).
var StagedVMCTL string

// StagedVMCTLManifest binds the staged vmctl at plan.
type StagedVMCTLManifest struct {
	Path string `json:"path"`
	// Record is the file as plan read it: identity, owner, mode 0500, size,
	// SHA-256 (equal to the plan's --vmctl-sha256).
	Record Record `json:"record"`
	// InstalledSHA256 is the installed release vmctl (VMCTLSHA256), which
	// step 03 does not execute; the staged one must differ from it.
	InstalledSHA256 string `json:"installed_vmctl_sha256"`
}

// TakesStagedVMCTL reports whether the selected installation's step 03 runs
// the staged vmctl: the one rule for both sides, as TakesAcceptedBoot is.
// lab-m5-teardown requires --vmctl-sha256 for plan exactly when it is true,
// and Plan refuses the value exactly when it is false.
func TakesStagedVMCTL() bool { return StagedVMCTL != "" }

func useStagedVMCTL(in *Installation) {
	StagedVMCTL = ""
	if in.M5 != nil && in.M5.StagedVMCTL {
		StagedVMCTL = in.Stage + "/" + stagedVMCTLName
	}
}

// CheckStagedVMCTLPin checks plan's --vmctl-sha256 against the rule
// (TakesStagedVMCTL), before any host access: lab-m5-teardown calls it at
// argument parsing, and Plan again.
func CheckStagedVMCTLPin(sha string) error {
	if !TakesStagedVMCTL() {
		if sha != "" {
			return errors.New("refusing: a staged vmctl is an input of the W6 resume only; this binding runs the installed vmctl at step 03")
		}
		return nil
	}
	if !hexPin.MatchString(sha) {
		return errors.New("plan requires the staged vmctl's SHA-256 (64 lowercase hex digits; teardown-run.sh VMCTL_SHA)")
	}
	if sha == VMCTLSHA256 {
		return errors.New("refusing: the staged vmctl pin is the installed release's vmctl, whose drain verifier refuses the transition-cleaned store")
	}
	return nil
}

// stagedVMCTLRecord reads the staged vmctl and refuses anything but the
// pinned bytes at the fixed path: a regular single-link file, root:root
// 0500, in the root 0700 teardown-r4 directory of the root 0700 stage, every
// ancestor root-owned and not group- or other-writable.
func (e *Env) stagedVMCTLRecord(sha string) (Record, error) {
	if !TakesStagedVMCTL() {
		return Record{}, errors.New("no staged vmctl is bound")
	}
	for _, d := range []string{filepath.Dir(StagedVMCTL), Stage} {
		r, err := e.inventoryRoot(d)
		if err != nil {
			return Record{}, fmt.Errorf("staged vmctl directory unavailable: %w", err)
		}
		if r.Kind != "dir" || r.UID != e.RootUID || r.GID != e.RootGID || r.Mode != 0o700 {
			return Record{}, fmt.Errorf("refusing: %s is not a root 0700 directory", d)
		}
	}
	for p := filepath.Dir(Stage); p != "/"; p = filepath.Dir(p) {
		d, err := e.inventoryRoot(p)
		if err != nil || d.Kind != "dir" || d.UID != e.RootUID || d.Mode&0o022 != 0 {
			return Record{}, fmt.Errorf("staged vmctl ancestor is not root-protected: %s", p)
		}
	}
	r, err := e.fileRecord(StagedVMCTL, e.rootOnly())
	if err != nil {
		return r, fmt.Errorf("staged vmctl unavailable (teardown-stage.sh WHAT=vmctl): %w", err)
	}
	if r.UID != e.RootUID || r.GID != e.RootGID || r.Mode != 0o500 {
		return r, fmt.Errorf("refusing: the staged vmctl %s is not root:root 0500 (teardown-stage.sh WHAT=vmctl)", StagedVMCTL)
	}
	if r.SHA256 != sha {
		return r, fmt.Errorf("refusing: the staged vmctl %s differs from its pin", StagedVMCTL)
	}
	return r, nil
}

// planStagedVMCTL binds the staged vmctl into the manifest (nil when step 03
// runs the installed vmctl).
func (e *Env) planStagedVMCTL(sha string) (*StagedVMCTLManifest, error) {
	if !TakesStagedVMCTL() {
		return nil, nil
	}
	if err := CheckStagedVMCTLPin(sha); err != nil {
		return nil, err
	}
	r, err := e.stagedVMCTLRecord(sha)
	if err != nil {
		return nil, err
	}
	return &StagedVMCTLManifest{Path: StagedVMCTL, Record: r, InstalledSHA256: VMCTLSHA256}, nil
}

// stagedVMCTLConsistent re-checks at apply what plan bound.
func stagedVMCTLConsistent(x *M5Manifest) bool {
	s := x.RecoverVMCTL
	if !TakesStagedVMCTL() {
		return s == nil
	}
	return s != nil && s.Path == StagedVMCTL && s.InstalledSHA256 == VMCTLSHA256 && CheckStagedVMCTLPin(s.Record.SHA256) == nil &&
		s.Record.Kind == "file" && s.Record.Mode == 0o500 && s.Record.Size > 0
}

// recoverVMCTL is the vmctl step 03 executes and its pin: the staged one the
// manifest binds, re-verified to be the planned file, or the installed one.
func (e *Env) recoverVMCTL(m *Manifest) (string, string, error) {
	if m.M5 == nil || m.M5.RecoverVMCTL == nil {
		if TakesStagedVMCTL() {
			return "", "", errors.New("the manifest binds no staged vmctl")
		}
		return VMCTL, VMCTLSHA256, nil
	}
	s := m.M5.RecoverVMCTL
	if !TakesStagedVMCTL() || s.Path != StagedVMCTL {
		return "", "", errors.New("the manifest's staged vmctl is not this binding's")
	}
	r, err := e.stagedVMCTLRecord(s.Record.SHA256)
	if err != nil {
		return "", "", err
	}
	if r != s.Record {
		return "", "", fmt.Errorf("refusing: the staged vmctl %s changed since plan", StagedVMCTL)
	}
	return StagedVMCTL, s.Record.SHA256, nil
}
