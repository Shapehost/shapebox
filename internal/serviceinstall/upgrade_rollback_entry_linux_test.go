//go:build integration

package serviceinstall

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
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
	refuse(opt, 4)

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
