package m3teardown

// sshd's privilege-separation directory after a reboot (the post-reset shape
// w3pp-e4-cold only; runbook "M-C post-reset route", "Post-reboot audit").
//
// MC-R r3 (30 November, boot c1613882…) refused at plan's generic sshd check:
//
//	sshd -t: sshd -t failed: exit status 255: Missing privilege separation directory: /run/sshd
//
// The W2″ install's route-account found ssh.service inactive and created
// /run/sshd itself, root:root 0755 (m5_lab02_install.py route_account: "sshd
// -t/-T need the privilege-separation directory that ssh.service creates on
// start. It is left in place"; receipt run_sshd_created true). /run is tmpfs:
// both power losses removed it, and ssh.service has not started on the run
// boot, so nothing re-created it.
//
// OpenSSH 9.6p1 (lab02: openssh-server 1:9.6p1-3ubuntu13.20) runs that check
// in test mode too: sshd.c main() fatal()s "Missing privilege separation
// directory" when stat(_PATH_PRIVSEP_CHROOT_DIR) fails or is not a directory,
// and "must be owned by root and not group or world-writable" otherwise,
// whenever privsep_chroot (sshd run as root) is set, before the -T dump and
// the test-mode exit (V_9_6_P1 sshd.c:1981-2005). sshd(8) has no flag that
// skips it: -G exits before it but also before the host keys are loaded, so it
// is not -t's validation. Ubuntu 24.04's ssh.service makes the directory as
// RuntimeDirectory=sshd with RuntimeDirectoryMode=0755 (no tmpfiles.d entry
// names it; observed in the package, 30 November probe).
//
// So for the post-reset shape r4 re-creates it exactly as route-account and
// ssh.service's RuntimeDirectory make it, before each sshd -t/-T: at plan's
// sshd check, and at 10-archive-00 before the fragment moves and again
// before sshd -t after it. Only:
//   - ssh.service loaded and inactive/dead (it never ran on this boot), or
//     active/running (its RuntimeDirectory then exists); any other state
//     refuses;
//   - when /run/sshd is absent and ssh.service is inactive: mkdir root:root
//     0755 (an active ssh.service without its runtime directory refuses);
//   - when /run/sshd is present: it must be exactly a root:root 0755
//     directory (not a symlink), whoever made it.
//
// /run must be a real directory (no symlink ancestor). The directory is left
// in place, as route-account left it (LeftInPlace already names it): a later
// start of ssh.service adopts it, its stop removes it, and the next reboot
// clears it. Plan records what it found in m5.cold.run_sshd; apply journals a
// re-creation before its mkdir (10-archive-00-sshd.run-sshd-before or
// -after), and the receipt lists every re-creation (m5.run_sshd_recreated).

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// runSSHDMode is what route-account's mkdir(RUN_SSHD, 0o755) and ssh.service's
// RuntimeDirectoryMode=0755 make.
const runSSHDMode = 0o755

// What plan records in m5.cold.run_sshd.
const (
	runSSHDPresent   = "present"
	runSSHDRecreated = "recreated"
)

// runSSHDBound is a plan record of /run/sshd.
func runSSHDBound(v string) bool { return v == runSSHDPresent || v == runSSHDRecreated }

// runSSHDStates are the ssh.service states in which r4 touches /run/sshd.
var runSSHDStates = map[string]bool{"inactive/dead": true, "active/running": true}

// runSSHDIs requires /run/sshd to be the root:root 0755 directory.
func (e *Env) runSSHDIs() error {
	r, err := e.inventoryRoot(RunSSHD)
	if err != nil {
		return fmt.Errorf("refusing: %s: %w", RunSSHD, err)
	}
	if r.Kind != "dir" || r.UID != e.RootUID || r.GID != e.RootGID || r.Mode != runSSHDMode {
		return fmt.Errorf("refusing: %s is a %s %d:%d %04o, not the root:root %04o directory route-account and ssh.service's RuntimeDirectory make: stop and escalate", RunSSHD, r.Kind, r.UID, r.GID, r.Mode, runSSHDMode)
	}
	return nil
}

// ensureRunSSHD is the post-reset shape's /run/sshd rule (above). It returns
// runSSHDPresent or runSSHDRecreated. before, if not nil, runs just before
// the mkdir (apply's journal record).
func (e *Env) ensureRunSSHD(ctx context.Context, before func() error) (string, error) {
	if coldForm() == nil {
		return "", errors.New("refusing: /run/sshd is re-created only in the post-reset shape")
	}
	u, err := e.Host.Unit(ctx, SSHUnit)
	if err != nil {
		return "", err
	}
	state := u.ActiveState + "/" + u.SubState
	if u.LoadState != "loaded" || !runSSHDStates[state] {
		return "", fmt.Errorf("refusing: %s is %s %s, neither inactive/dead nor active/running: r4 re-creates %s only beside a stopped or running ssh.service; stop and escalate", SSHUnit, u.LoadState, state, RunSSHD)
	}
	if err = e.noSymlinkAncestors(RunSSHD); err != nil {
		return "", fmt.Errorf("refusing: %s: %w", RunSSHD, err)
	}
	present, err := exists(e.path(RunSSHD))
	if err != nil {
		return "", err
	}
	if present {
		return runSSHDPresent, e.runSSHDIs()
	}
	if state != "inactive/dead" {
		return "", fmt.Errorf("refusing: %s is %s but its RuntimeDirectory %s is missing: stop and escalate", SSHUnit, state, RunSSHD)
	}
	if before != nil {
		if err = before(); err != nil {
			return "", err
		}
	}
	if err = os.Mkdir(e.path(RunSSHD), runSSHDMode); err != nil {
		if !os.IsExist(err) {
			return "", err
		}
		// ssh.service started between the check and the mkdir: its
		// RuntimeDirectory made it.
		return runSSHDPresent, e.runSSHDIs()
	}
	if err = os.Lchown(e.path(RunSSHD), int(e.RootUID), int(e.RootGID)); err != nil {
		return "", err
	}
	if err = os.Chmod(e.path(RunSSHD), runSSHDMode); err != nil {
		return "", err
	}
	return runSSHDRecreated, e.runSSHDIs()
}

// runSSHDPhases are apply's two sshd checks at 10-archive-00.
const (
	runSSHDBefore = "before"
	runSSHDAfter  = "after"
)

func runSSHDKind(phase string) string { return "run-sshd-" + phase }

// runSSHDAtApply is ensureRunSSHD at 10-archive-00 (the post-reset shape
// only): a re-creation is journaled before its mkdir.
func (e *Env) runSSHDAtApply(ctx context.Context, m *Manifest, sha, phase string) error {
	if m.M5 == nil || m.M5.Cold == nil {
		return nil
	}
	_, err := e.ensureRunSSHD(ctx, func() error {
		return e.writeStep(sshdStep(), runSSHDKind(phase), sha, runSSHDRecreated, true)
	})
	return err
}

// sshReloadCold is apply's reload decision for the post-reset shape: reload
// a running ssh.service, leave an inactive one (it never ran on this boot;
// its next start reads the configuration without the fragment, after its own
// ExecStartPre sshd -t), refuse any other state.
func sshReloadCold(u UnitState) (bool, error) {
	switch u.ActiveState + "/" + u.SubState {
	case "active/running":
		return true, nil
	case "inactive/dead":
		return false, nil
	}
	return false, fmt.Errorf("refusing: %s is %s/%s after the fragment's removal, neither active/running (reload) nor inactive/dead (no reload): stop and escalate", SSHUnit, u.ActiveState, u.SubState)
}

// runSSHDRecreatedBy lists where this run re-created /run/sshd: "plan", and
// each 10-archive-00 phase that journaled one.
func (e *Env) runSSHDRecreatedBy(m *Manifest, sha string) ([]string, error) {
	if m.M5 == nil || m.M5.Cold == nil {
		return nil, nil
	}
	out := []string{}
	if m.M5.Cold.RunSSHD == runSSHDRecreated {
		out = append(out, "plan")
	}
	for _, phase := range []string{runSSHDBefore, runSSHDAfter} {
		ok, detail, err := e.readStep(sshdStep(), runSSHDKind(phase), sha)
		if err != nil {
			return nil, err
		}
		if ok {
			if string(detail) != `"`+runSSHDRecreated+`"` {
				return nil, fmt.Errorf("the %s record of %s is malformed", runSSHDKind(phase), sshdStep())
			}
			out = append(out, sshdStep()+":"+phase)
		}
	}
	return out, nil
}
