//go:build integration

package serviceinstall

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Only scripts/lab/rollback-entry-test.sh should opt in. All installed
// paths created below belong to disposable container mounts.
func requireRollbackSandbox(t *testing.T) {
	t.Helper()
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_ROLLBACK") != "1" {
		t.Skip("requires isolated rollback container")
	}
	var fs unix.Statfs_t
	journalOK(t, unix.Statfs("/", &fs))
	if os.Geteuid() != 0 || os.Getegid() != 0 || os.TempDir() != "/root" || fs.Flags&unix.ST_RDONLY == 0 {
		t.Fatal("expected isolated root with read-only filesystem and TMPDIR=/root")
	}
	devices := make(map[uint64]bool)
	for _, path := range []string{"/root", "/opt", "/etc"} {
		var st unix.Stat_t
		journalOK(t, unix.Lstat(path, &st))
		journalOK(t, unix.Statfs(path, &fs))
		if st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 || fs.Type != unix.TMPFS_MAGIC || devices[uint64(st.Dev)] {
			t.Fatalf("expected separate private tmpfs at %s", path)
		}
		devices[uint64(st.Dev)] = true
	}
	for _, path := range []string{releaseRoot, configRoot, "/etc/systemd", "/usr/bin/systemctl", "/bin/systemctl", "/run/systemd/private", "/run/dbus/system_bus_socket"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("expected %s absent", path)
		}
	}
}

func TestRollbackEntryUnavailable(t *testing.T) {
	requireRollbackSandbox(t)
	pin := func(path string) *os.File {
		t.Helper()
		f, err := os.Open(path)
		journalOK(t, err)
		t.Cleanup(func() { journalOK(t, f.Close()) })
		return f
	}
	groups := pin("/sys/fs/cgroup")
	if !stoppedUpgradeRoot(groups) {
		t.Fatal("requires cgroup v2 root")
	}
	var st unix.Stat_t
	journalOK(t, unix.Fstat(int(groups.Fd()), &st))
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	if !bootPattern.MatchString(boot) {
		t.Fatal("invalid boot ID")
	}
	c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
		f.e.Installed.Snapshot.BootID = boot
		f.e.Generation.BootID = boot
		f.e.Generation.CgroupDevice = uint64(st.Dev)
		f.b.GenerationSHA256 = f.e.Generation.SHA256()
		f.a.GenerationSHA256 = f.b.GenerationSHA256
	})
	data := c.j.data
	tail := writeInterruptedPrefix(t, c, "swapped")
	addRollbackIntent(t, tail, "swapped")
	intent := filepath.Join(data.Name(), "service-upgrade", tail.Directory, "rollback_intent.json")
	journalOK(t, exclusive(intent, []byte(tail.Records["rollback_intent.json"]), 0600))
	historical := string(upgradeJSON(t, tail.Proof))

	opt := pin("/opt")
	upgradeFixtureReleaseDir(t, releaseRoot)
	upgradeFixtureReleaseDir(t, releaseRoot+"/releases")
	for _, body := range []string{"old", "new"} {
		dir := filepath.Join(releaseRoot, "releases", hash([]byte(body)))
		upgradeFixtureReleaseDir(t, dir)
		journalOK(t, exclusive(dir+"/node-agent", []byte(body), 0555))
	}

	units := filepath.Dir(unitPath(nodeUnitName))
	journalOK(t, mkdirOwned("/etc/systemd", 0755))
	journalOK(t, mkdirOwned(units, 0755))
	journalOK(t, mkdirOwned(configRoot, 0700))
	files := upgradeFormFiles{backups: pin(rootFixture(t)), units: pin(units), config: pin(configRoot)}
	p := c.f.e.Installed
	const preflight = configRoot + "/preflight.json"
	body, err := DeriveTeardownFile(p, preflight, []byte(c.f.initial.HelperPreflight))
	journalOK(t, err)
	// A partial restore leaves only the helper on the new agent.
	want := map[string]bool{unitPath(helperUnitName): true, unitPath(nodeUnitName): false, preflight: false}
	for path, content := range map[string]string{
		unitPath(helperUnitName): p.HelperUnit, unitPath(nodeUnitName): p.NodeUnit, preflight: string(body),
	} {
		mode := os.FileMode(0644)
		if path == preflight {
			mode = 0600
		}
		journalOK(t, exclusive(filepath.Join(files.backups.Name(), filepath.Base(path)), []byte(content), mode))
		if want[path] {
			content = strings.ReplaceAll(content, p.Agent.SHA256, c.f.b.TargetAgentSHA256)
		}
		journalOK(t, exclusive(path, []byte(content), mode))
	}

	// Supply a valid forwarding input on a separate DATA root. Neither
	// network entry point should get past the shared configuration lock.
	network := networkConfig{Version: 1, DataDir: rootFixture(t), PlanDigest: p.Digest}
	// Contention must stop both entry points before they read even a
	// missing configuration. Otherwise a pre-lock read could select stale DATA.
	blocked := func(ctx context.Context) {
		t.Helper()
		for _, run := range []func(context.Context, string) error{PrepareIPv4Forwarding, RecoverIPv4Forwarding} {
			if err := run(ctx, networkConfigPath); err == nil || err.Error() != "installation already running" {
				t.Fatalf("expected forwarding lock contention, got %v", err)
			}
			entries, err := os.ReadDir(network.DataDir)
			journalOK(t, err)
			if len(entries) != 0 {
				t.Fatal("blocked forwarding changed DATA")
			}
			probe, err := os.Open(configRoot)
			journalOK(t, err)
			defer probe.Close()
			if err := unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
				t.Fatal("forwarding displaced the configuration lock", err)
			}
		}
	}
	func() {
		lock, err := lockData(configRoot)
		journalOK(t, err)
		defer func() { journalOK(t, lock.Close()) }()
		if _, err := os.Lstat(networkConfigPath); !os.IsNotExist(err) {
			t.Fatal("expected missing forwarding configuration", err)
		}
		blocked(t.Context())
		// Teardown already owns the configuration lock. Only its descriptor
		// may reach the missing input, without reopening or releasing the lock.
		var missing *os.PathError
		err = RecoverTeardownForwarding(t.Context(), lock)
		if !errors.Is(err, os.ErrNotExist) || !errors.As(err, &missing) || missing.Path != networkConfigPath {
			t.Fatalf("expected missing network configuration under caller lock, got %v", err)
		}
		requireRollbackExclusive(t, configRoot)
		if err := RecoverTeardownForwarding(t.Context(), files.config); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("accepted unlocked descriptor while another owns the lock: %v", err)
		}
		requireRollbackExclusive(t, configRoot)
	}()
	t.Run("forwarding_directory", checkForwardingDirectoryReplacement)
	t.Run("forwarding_completion", checkForwardingCompletionLock)
	checkTeardownForwardingRefusals(t, files.config, files.backups.Name())
	journalOK(t, exclusive(networkConfigPath, upgradeJSON(t, network), 0600))
	_, networkHash, err := loadNetworkConfig(networkConfigPath)
	journalOK(t, err)
	ctx := t.Context()
	stamp, err := lockedUpgradeDataStamp(data)
	journalOK(t, err)
	journal, err := scanInterruptedJournal(data)
	journalOK(t, err)
	first, err := files.scan(ctx)
	journalOK(t, err)
	releases := &interruptedReleases{opt: opt}
	before, err := releases.scan(ctx, tail, true)
	journalOK(t, err)
	reads := *c.reads
	got, err := c.w.reviewRollbackFormsLocked(ctx, data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, files.observe)
	if err != nil || !maps.Equal(got, want) || *c.reads-reads != 4 {
		t.Fatalf("files control: forms %v, error %v, issuer reads %d", got, err, *c.reads-reads)
	}
	if obs, err := observeRollbackUnits(ctx, p); err != ErrRecoveryRequired || obs != (rollbackUnits{}) {
		t.Fatal("service observation must refuse without systemd")
	}
	refuse := func(root *os.File, wantReads int) {
		t.Helper()
		start := *c.reads
		got, err := c.w.reviewStoppedRollbackLocked(ctx, data, root, groups, c.s, c.prior, c.rows, tail.Reviewed, historical, files)
		if got != nil || err != ErrRecoveryRequired || *c.reads-start != wantReads {
			t.Fatalf("root %s: forms %v, error %v, issuer reads %d, want refusal after %d", root.Name(), got, err, *c.reads-start, wantReads)
		}
	}
	refuse(files.backups, 0)

	// The forwarding transaction takes its own lock on the config
	// directory even when another caller already owns DATA.
	func() {
		forwarding, err := lockData(configRoot)
		journalOK(t, err)
		defer func() { journalOK(t, forwarding.Close()) }()
		refuse(opt, 0)
		if _, err := lockedUpgradeDataStamp(forwarding); err != nil {
			t.Fatal("competing review displaced the forwarding lock", err)
		}
	}()

	// A competing unit writer must prevent even the first issuer read.
	func() {
		release, err := lockServiceInstall(network.DataDir)
		journalOK(t, err)
		defer release()
		refuse(opt, 0)
		requireRollbackExclusive(t, units)
	}()

	// Exercise the other two installed entry points on the same isolated
	// mounts, with a separate admission-closed journal for each case.
	for _, busy := range []string{"units", "config", "available"} {
		t.Run(busy, func(t *testing.T) {
			checkServiceEntryLocks(t, busy, opt, groups, files)
		})
	}

	// With the CA absent, reading inputs before locking would return
	// ENOENT instead of contention. Keep the agent state separate from DATA.
	trust := nodeclient.TrustStageRequest{
		NodeCAFile: configRoot + "/node-ca.pem", StateDirectory: rootFixture(t),
		Step: nodepki.NodeTrustStepUnstage,
	}
	var state unix.Stat_t
	journalOK(t, unix.Lstat(trust.StateDirectory, &state))
	checkTrust := func(busy bool) {
		t.Helper()
		_, err := nodeclient.TrustStageApply(trust, hash([]byte("unavailable trust set")))
		if busy {
			if !errors.Is(err, nodeclient.ErrTrustStageBusy) {
				t.Fatalf("expected trust staging contention, got %v", err)
			}
			requireRollbackExclusive(t, configRoot)
		} else {
			var missing *os.PathError
			if !errors.Is(err, os.ErrNotExist) || !errors.As(err, &missing) || missing.Path != trust.NodeCAFile {
				t.Fatalf("expected missing CA after lock release, got %v", err)
			}
		}
		var current unix.Stat_t
		journalOK(t, unix.Lstat(trust.StateDirectory, &current))
		entries, err := os.ReadDir(trust.StateDirectory)
		journalOK(t, err)
		if interruptedStamp(current) != interruptedStamp(state) || len(entries) != 0 {
			t.Fatal("trust staging changed agent state")
		}
		if _, err := os.Lstat(trust.NodeCAFile); !os.IsNotExist(err) {
			t.Fatal("expected CA to remain absent", err)
		}
	}
	fetch := c.w.Fetch
	checks := 0
	c.w.Fetch = func(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		requireRollbackExclusive(t, units)
		requireRollbackExclusive(t, configRoot)
		if release, err := lockServiceInstall(network.DataDir); err == nil {
			release()
			t.Fatal("second installation acquired shared units")
		}
		// A refused installer must release its own DATA lock.
		other, err := lockData(network.DataDir)
		journalOK(t, err)
		journalOK(t, other.Close())
		blocked(ctx)
		checkTrust(true)
		checks++
		return fetch(ctx, node, install, nonce)
	}
	refuse(opt, 4)
	if checks != 2 {
		t.Fatalf("checked unit and configuration locks at %d issuer challenges, want 2", checks)
	}
	checkTrust(false)
	// The missing systemd observer must leave both directories unlocked.
	for _, path := range []string{units, configRoot} {
		again, err := lockData(path)
		journalOK(t, err)
		journalOK(t, again.Close())
	}

	if _, digest, err := loadNetworkConfig(networkConfigPath); err != nil || digest != networkHash {
		t.Fatal("forwarding config changed", err)
	}
	after, err := releases.scan(ctx, tail, true)
	journalOK(t, err)
	_, _, err = files.confirm(ctx, first)
	journalOK(t, err)
	final, err := scanInterruptedJournal(data)
	journalOK(t, err)
	last, err := lockedUpgradeDataStamp(data)
	journalOK(t, err)
	if stamp != last || before != after || !reflect.DeepEqual(journal, final) {
		t.Fatal("rollback diagnostic changed DATA, journal or releases")
	}
}

// The final observation can match even after the configuration lock is
// lost. Leave the intent for recovery without publishing completion.
func checkForwardingCompletionLock(t *testing.T) {
	data := t.TempDir()
	before := forwardingFixture()
	io := &fakeForwarding{s: before}
	intact := func() bool { return len(io.writes) < 2 }
	err := forwardingJournalTransaction(t.Context(), networkConfig{DataDir: data}, strings.Repeat("a", 64), io, before, false, intact)
	if !errors.Is(err, ErrRecoveryRequired) || !reflect.DeepEqual(io.s, forwardingTarget(before)) || len(io.writes) != 2 {
		t.Fatal("expected loss of ownership after both simulated writes", err, io.writes)
	}
	entries, err := os.ReadDir(filepath.Join(data, "service-network", before.BootID))
	journalOK(t, err)
	if len(entries) != 1 || entries[0].Name() != "intent.json" {
		t.Fatal("expected only the original forwarding intent")
	}
}

// Simulate a standalone caller paused after opening the configuration
// directory. Its flock succeeds after replacement, but covers the old inode.
func checkForwardingDirectoryReplacement(t *testing.T) {
	t.Helper()
	stale, err := os.Open(configRoot)
	journalOK(t, err)
	defer func() { journalOK(t, stale.Close()) }()
	const moved = configRoot + ".old"
	journalOK(t, os.Rename(configRoot, moved))
	defer func() { journalOK(t, os.Rename(moved, configRoot)) }()
	journalOK(t, mkdirOwned(configRoot, 0700))
	defer func() { journalOK(t, os.Remove(configRoot)) }()
	journalOK(t, unix.Flock(int(stale.Fd()), unix.LOCK_EX|unix.LOCK_NB))

	for _, recover := range []bool{false, true} {
		if err := networkTransactionWithLock(t.Context(), networkConfigPath, recover, stale); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("recover=%t: stale lock reached configuration lookup: %v", recover, err)
		}
		requireRollbackExclusive(t, moved)
	}

	// Neither directory contains network.json. Only the current lock
	// should allow either transaction to reach the missing file.
	current, err := lockData(configRoot)
	journalOK(t, err)
	defer func() { journalOK(t, current.Close()) }()
	for _, recover := range []bool{false, true} {
		var missing *os.PathError
		err := networkTransactionWithLock(t.Context(), networkConfigPath, recover, current)
		if !errors.Is(err, os.ErrNotExist) || !errors.As(err, &missing) || missing.Path != networkConfigPath {
			t.Fatalf("recover=%t: expected missing configuration under current lock, got %v", recover, err)
		}
		requireRollbackExclusive(t, configRoot)
	}
}

func checkTeardownForwardingRefusals(t *testing.T, config *os.File, other string) {
	t.Helper()
	refuse := func(reason string, dir *os.File) {
		t.Helper()
		if err := RecoverTeardownForwarding(t.Context(), dir); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("%s: expected refusal before reading network configuration, got %v", reason, err)
		}
	}
	wrong, err := lockData(other)
	journalOK(t, err)
	defer func() { journalOK(t, wrong.Close()) }()
	refuse("wrong locked directory", wrong)
	requireRollbackExclusive(t, other)
	probe, err := os.Open(configRoot)
	journalOK(t, err)
	defer func() { journalOK(t, probe.Close()) }()
	refuse("unlocked configuration", config)
	journalOK(t, unix.Flock(int(probe.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	journalOK(t, unix.Flock(int(probe.Fd()), unix.LOCK_UN))

	// A refused shared lock must stay shared. An independent descriptor
	// can take a read lock but cannot take a write lock.
	journalOK(t, unix.Flock(int(config.Fd()), unix.LOCK_SH|unix.LOCK_NB))
	defer func() { journalOK(t, unix.Flock(int(config.Fd()), unix.LOCK_UN)) }()
	refuse("shared configuration", config)
	if err := unix.Flock(int(probe.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != unix.EWOULDBLOCK {
		t.Fatal("lost caller's shared configuration lock", err)
	}
	journalOK(t, unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB))
}

// A duplicate of the lock holder's descriptor would not test exclusion.
func requireRollbackExclusive(t *testing.T, path string) {
	t.Helper()
	probe, err := os.Open(path)
	journalOK(t, err)
	defer func() { journalOK(t, probe.Close()) }()
	if err := unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
		t.Fatalf("shared lock on %s: got %v, want contention", path, err)
	}
}

func checkServiceEntryLocks(t *testing.T, busy string, opt, groups *os.File, files upgradeFormFiles) {
	ctx := t.Context()
	c := newLockedCatalogFixture(t, "initial")
	data := c.j.data
	tail := writeInterruptedPrefix(t, c, "admission_closed")
	historical := string(upgradeJSON(t, tail.Proof))
	before, err := scanInterruptedJournal(data)
	journalOK(t, err)
	stamp, err := lockedUpgradeDataStamp(data)
	journalOK(t, err)
	var agent unix.Stat_t
	g := c.f.e.Generation
	journalOK(t, unix.Lstat(filepath.Join(releaseRoot, "releases", g.HelperSHA256, "node-agent"), &agent))
	helper := upgradeHelperProcess{pid: 8501, start: 10, digest: g.HelperSHA256, executable: interruptedStamp(agent)}
	if !helper.pinned() || !g.ValidQualificationGeneration() {
		t.Fatal("invalid helper or generation")
	}

	// Establish that the journal reaches a stopped observation with
	// synthetic service facts before checking the real entry's refusal.
	observations := 0
	releases := &interruptedReleases{opt: opt, intentAgent: helper.executable, stopped: func(context.Context, upgradeReplayHistory, upgradeInterruptedTail) error {
		observations++
		return nil
	}}
	got, _, err := c.w.reviewInterruption(ctx, data, c.s, c.prior, c.rows, tail.Reviewed, historical, nil, releases, false)
	if err != nil || got != upgradeInspectAdmission || observations != 1 || !releases.present || *c.reads != 4 {
		t.Fatalf("admission control: result %v, error %v, observations %d, reads %d", got, err, observations, *c.reads)
	}

	checkLocks := func() {
		t.Helper()
		requireRollbackExclusive(t, TeardownUnitDir)
		requireRollbackExclusive(t, configRoot)
	}
	challenges := 0
	fetch := c.w.Fetch
	c.w.Fetch = func(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		challenges++
		checkLocks()
		return fetch(ctx, node, install, nonce)
	}
	attempt := func(run func()) {
		t.Helper()
		if busy == "available" {
			run()
		} else {
			path := TeardownUnitDir
			if busy == "config" {
				path = configRoot
			}
			func() {
				other, err := lockData(path)
				journalOK(t, err)
				defer other.Close()
				run()
				requireRollbackExclusive(t, path)
			}()
		}
		for _, path := range []string{TeardownUnitDir, configRoot} {
			again, err := lockData(path)
			journalOK(t, err)
			journalOK(t, again.Close())
		}
	}
	want := 0
	if busy == "available" {
		want = 1
	}
	attempt(func() {
		start := *c.reads
		err := c.w.reviewStoppedInterruptionLocked(ctx, data, opt, groups, files.units, files.config, c.s, c.prior, c.rows, tail.Reviewed, historical, helper)
		if err != ErrRecoveryRequired || challenges != 2*want || *c.reads-start != 4*want {
			t.Fatalf("stopped review: error %v, challenges %d, reads %d", err, challenges, *c.reads-start)
		}
	})

	dir, err := os.Open(filepath.Join(data.Name(), "service-upgrade", tail.Directory))
	journalOK(t, err)
	defer dir.Close()
	attempt(func() {
		checks := 0
		exclusive := func(context.Context) error {
			checks++
			checkLocks()
			return ErrRecoveryRequired // stop before any freezer operation
		}
		publish := func(context.Context) error {
			t.Fatal("unexpected publication")
			return ErrRecoveryRequired
		}
		err := runInstalledForwardFreeze(ctx, data, dir, files.units, files.config, tail.Reviewed, before.upgradeJournalSnapshot, c.f.e, helper, publish, exclusive)
		if err != ErrRecoveryRequired || checks != want {
			t.Fatalf("forward freeze: error %v, authority checks %d", err, checks)
		}
	})
	after, err := scanInterruptedJournal(data)
	journalOK(t, err)
	last, err := lockedUpgradeDataStamp(data)
	journalOK(t, err)
	if stamp != last || !reflect.DeepEqual(before, after) {
		t.Fatal("entry changed DATA or journal")
	}
}
