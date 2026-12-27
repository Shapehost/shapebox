package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Before READY=1 the helper waits in the service root for permission to
// create delegated children. This observation cannot stand in for the
// running helper check, which requires membership in /supervisor.
func observeActivatingHelper(ctx context.Context, pid int, digest, bootID string) (upgradeHelperProcess, activatingHelper, error) {
	var zero upgradeHelperProcess
	const path = releaseRoot + "/releases"
	if upgradeReviewExpired(ctx) || os.Geteuid() != 0 || pid <= 1 || pid > 1<<31-1 ||
		!bootPattern.MatchString(bootID) || !upgradeReleaseDigest.MatchString(digest) || rootPath(path, true) != nil {
		return zero, activatingHelper{}, ErrRecoveryRequired
	}
	releases, err := os.Open(path)
	if err != nil {
		return zero, activatingHelper{}, ErrRecoveryRequired
	}
	defer releases.Close()
	// Extend the lifetime check across both systemd samples, including
	// the intervals outside observeUpgradeHelper's executable check.
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return zero, activatingHelper{}, ErrRecoveryRequired
	}
	defer unix.Close(fd)
	read := func() (activatingHelper, error) {
		if upgradeReviewExpired(ctx) || !rollbackRootMatches(releases, path) {
			return activatingHelper{}, ErrRecoveryRequired
		}
		raw, err := command(ctx, "/usr/bin/systemctl", "show", helperUnitName, "--all", "--no-pager", "--property="+activatingProperties)
		if err != nil {
			return activatingHelper{}, ErrRecoveryRequired
		}
		s, err := parseActivatingHelper(raw, pid)
		if err != nil {
			return activatingHelper{}, ErrRecoveryRequired
		}
		job, err := command(ctx, "/usr/bin/systemctl", "show", s.job, "--all", "--no-pager", "--property=Id,Unit,JobType,State")
		if err != nil || !activatingStartJob(job, s.job) {
			return activatingHelper{}, ErrRecoveryRequired
		}
		boot, err := smallText("/proc/sys/kernel/random/boot_id")
		group, groupErr := boundedMemoryRead("/proc/" + strconv.Itoa(pid) + "/cgroup")
		if err != nil || boot != bootID || groupErr != nil || string(group) != "0::"+helperMemoryCgroup+"\n" || upgradeReviewExpired(ctx) {
			return activatingHelper{}, ErrRecoveryRequired
		}
		return s, nil
	}
	before, err := read()
	if err != nil {
		return zero, activatingHelper{}, ErrRecoveryRequired
	}
	// Hash the installed executable under a pidfd and check all four UID
	// and GID fields, start ticks and executable identity around the hash.
	process, err := observeUpgradeHelper(ctx, int(releases.Fd()), pid, digest)
	if err != nil || !process.pinned() {
		return zero, activatingHelper{}, ErrRecoveryRequired
	}
	after, err := read()
	n, pollErr := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
	if err != nil || after != before || pollErr != nil || n != 0 || upgradeReviewExpired(ctx) {
		return zero, activatingHelper{}, ErrRecoveryRequired
	}
	return process, before, nil
}

const activatingProperties = activeServiceProperties + ",Type,NotifyAccess,User,Group,Delegate"

type activatingHelper struct {
	unit upgradeUnitObservation
	job  string
}

func parseActivatingHelper(raw []byte, pid int) (activatingHelper, error) {
	var zero activatingHelper
	if pid <= 1 || pid > 1<<31-1 || len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' {
		return zero, ErrRecoveryRequired
	}
	required := map[string]string{
		"Type": "notify", "NotifyAccess": "main", "User": "root", "Group": "61002", "Delegate": "yes",
	}
	var common strings.Builder
	var job string
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return zero, ErrRecoveryRequired
		}
		if want, special := required[key]; special {
			if value != want {
				return zero, ErrRecoveryRequired
			}
			delete(required, key)
			continue
		}
		// The ordinary parser forbids all pending jobs. Save the exact
		// ID for the separate start-job check and comparison across reads.
		if key == "Job" {
			id, err := strconv.ParseUint(value, 10, 32)
			if err != nil || id == 0 || strconv.FormatUint(id, 10) != value || job != "" {
				return zero, ErrRecoveryRequired
			}
			job = value
			line = "Job="
		}
		common.WriteString(line)
		common.WriteByte('\n')
	}
	u, err := parseUpgradeUnitState([]byte(common.String()), helperUnitName, true)
	if err != nil || len(required) != 0 || job == "" || u.MainPID != pid || u.control != helperMemoryCgroup ||
		u.LoadState != "loaded" || u.ActiveState != "activating" || u.SubState != "start" || u.FragmentPath != unitPath(helperUnitName) ||
		(u.UnitFileState != "enabled" && u.UnitFileState != "disabled") {
		return zero, ErrRecoveryRequired
	}
	return activatingHelper{unit: u, job: job}, nil
}

func activatingStartJob(raw []byte, job string) bool {
	if len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' {
		return false
	}
	want := map[string]string{"Id": job, "Unit": helperUnitName, "JobType": "start", "State": "running"}
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || v == "" || want[k] != v {
			return false
		}
		delete(want, k)
	}
	return len(want) == 0
}

// Bind the same running start job across the fleet lease handoff. A
// compatible job may have merged, so this does not prove who submitted it.
type activationHandoff struct {
	stamp   upgradeJournalStamp
	observe func(context.Context, int) (upgradeHelperProcess, activatingHelper, error)
	release func(context.Context) error
	accept  func(context.Context, upgradeHelperProcess, string) error
}

func (h activationHandoff) dispatch(ctx context.Context, gate helperStartGate, run func(context.Context) error) error {
	var selected upgradeHelperProcess
	var activation activatingHelper
	before := func(c context.Context, pid int) error {
		p, a, err := h.observe(c, pid)
		if err != nil || !p.pinned() || p.pid != pid || p.executable != h.stamp ||
			a.unit.MainPID != pid || a.job == "" || a.unit.invocation == "" || upgradeReviewExpired(c) || h.release(c) != nil {
			return ErrRecoveryRequired
		}
		selected, activation = p, a
		return nil
	}
	after := func(c context.Context, pid int) error {
		p, a, err := h.observe(c, pid)
		if err != nil || !p.pinned() || p.pid != pid || p != selected || a != activation || upgradeReviewExpired(c) {
			return ErrRecoveryRequired
		}
		return h.accept(c, p, a.unit.invocation)
	}
	return dispatchGatedHelper(ctx, gate, run, before, after)
}
