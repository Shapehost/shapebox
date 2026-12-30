package serviceinstall

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Model the request and its asynchronous acknowledgement independently.
// All control files are ordinary files under a disposable directory.
func TestUpgradeFreezerPin(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned freezer fixture")
	}
	const (
		thawed = "populated 1\nfrozen 0\n"
		frozen = "populated 1\nfrozen 1\n"
	)
	type fixture struct {
		root                   *os.File
		group, request, events string
		device, inode          uint64
	}
	setup := func(t *testing.T) fixture {
		t.Helper()
		base := t.TempDir()
		group := base + helperMemoryCgroup
		journalOK(t, os.MkdirAll(group, 0755))
		root, err := os.Open(base)
		journalOK(t, err)
		t.Cleanup(func() { journalOK(t, root.Close()) })
		var st unix.Stat_t
		journalOK(t, unix.Stat(group, &st))
		f := fixture{root, group, group + "/cgroup.freeze", group + "/cgroup.events", uint64(st.Dev), st.Ino}
		journalOK(t, os.WriteFile(f.request, []byte("0\n"), 0644))
		journalOK(t, os.WriteFile(f.events, []byte(thawed), 0444))
		return f
	}
	open := func(t *testing.T, f fixture) *upgradeFreezerPin {
		t.Helper()
		p, err := pinUpgradeFreezer(f.root, f.device, f.inode)
		journalOK(t, err)
		if p == nil || !p.intact() {
			t.Fatal("expected an intact freezer pin")
		}
		t.Cleanup(func() { p.close() })
		return p
	}
	checkFile := func(t *testing.T, path, want string) {
		t.Helper()
		got, err := os.ReadFile(path)
		journalOK(t, err)
		if string(got) != want {
			t.Fatalf("got %q at %s, want %q", got, path, want)
		}
	}
	t.Run("delegated helper directory", func(t *testing.T) {
		f := setup(t)
		journalOK(t, os.Chown(f.group, 0, int(GID)))
		p := open(t, f)
		journalOK(t, os.Chown(f.group, 0, 0))
		if p.intact() {
			t.Fatal("changed directory group retained a freezer pin")
		}
	})
	for _, control := range []string{"cgroup.events", "cgroup.freeze"} {
		t.Run("helper control group "+control, func(t *testing.T) {
			f := setup(t)
			journalOK(t, os.Chown(f.group, 0, int(GID)))
			p := open(t, f)
			journalOK(t, os.Chown(f.group+"/"+control, 0, int(GID)))
			if p.intact() {
				t.Fatal("helper control file inherited the service group")
			}
			if next, err := pinUpgradeFreezer(f.root, f.device, f.inode); next != nil || err != ErrRecoveryRequired {
				t.Fatal("reopened helper control with the service group")
			}
		})
	}
	t.Run("independent request and acknowledgement", func(t *testing.T) {
		f := setup(t)
		p := open(t, f)
		check := func(request, event bool) {
			t.Helper()
			r, e, err := p.state()
			if err != nil || r != request || e != event {
				t.Fatalf("request %t, event %t, error %v, want %t and %t", r, e, err, request, event)
			}
		}
		check(false, false)
		journalOK(t, p.write(true))
		checkFile(t, f.request, "1\n")
		checkFile(t, f.events, thawed)
		check(true, false)
		journalOK(t, os.WriteFile(f.events, []byte(frozen), 0444))
		check(true, true)
		journalOK(t, p.write(false))
		checkFile(t, f.request, "0\n")
		checkFile(t, f.events, frozen)
		check(false, true)
		journalOK(t, os.WriteFile(f.events, []byte(thawed), 0444))
		check(false, false)
	})
	t.Run("closed pin", func(t *testing.T) {
		f := setup(t)
		p := open(t, f)
		p.close()
		if p.intact() {
			t.Fatal("closed pin is intact")
		}
		if _, _, err := p.state(); err != ErrRecoveryRequired {
			t.Fatalf("read returned %v", err)
		}
		if err := p.write(true); err != ErrRecoveryRequired {
			t.Fatalf("write returned %v", err)
		}
		checkFile(t, f.request, "0\n")
	})
	for _, tc := range []struct {
		name, control, event string
	}{
		{"empty request", "", thawed},
		{"short request", "1", thawed},
		{"invalid request", "2\n", thawed},
		{"extra request", "0\n1\n", thawed},
		{"empty events", "1\n", ""},
		{"unpopulated", "1\n", "populated 0\nfrozen 1\n"},
		{"invalid frozen", "1\n", "populated 1\nfrozen 2\n"},
		{"short events", "1\n", strings.TrimSuffix(frozen, "\n")},
		{"duplicate frozen", "1\n", frozen + "frozen 0\n"},
		{"extra bytes", "1\n", frozen + strings.Repeat("x", 4096)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			p := open(t, f)
			journalOK(t, os.WriteFile(f.request, []byte(tc.control), 0644))
			journalOK(t, os.WriteFile(f.events, []byte(tc.event), 0444))
			if _, _, err := p.state(); err != ErrRecoveryRequired {
				t.Fatalf("malformed state returned %v", err)
			}
		})
	}
	for _, name := range []string{"wrong device", "wrong inode", "nil root"} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			switch name {
			case "wrong device":
				f.device++
			case "wrong inode":
				f.inode++
			case "nil root":
				f.root = nil
			}
			if p, err := pinUpgradeFreezer(f.root, f.device, f.inode); p != nil || err != ErrRecoveryRequired {
				t.Fatalf("unexpected pin or refusal: %v", err)
			}
		})
	}

	// Keep the old inode alive when replacing a path. Check both the old
	// and new request files after every refused write.
	for _, name := range []string{
		"group replacement", "group symlink", "group writable", "group owner",
		"request replacement", "request symlink", "request writable", "request owner", "request group", "request hard link",
		"events replacement", "events symlink", "events writable", "events owner", "events group", "events hard link",
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			p := open(t, f)
			target, change, _ := strings.Cut(name, " ")
			path := map[string]string{"group": f.group, "request": f.request, "events": f.events}[target]
			old := f.root.Name() + "/original"
			switch change {
			case "replacement", "symlink":
				journalOK(t, os.Rename(path, old))
				switch {
				case change == "symlink":
					journalOK(t, os.Symlink(old, path))
				case target == "group":
					journalOK(t, os.Mkdir(path, 0755))
					journalOK(t, os.WriteFile(f.request, []byte("0\n"), 0644))
					journalOK(t, os.WriteFile(f.events, []byte(thawed), 0444))
				default:
					body, err := os.ReadFile(old)
					journalOK(t, err)
					journalOK(t, os.WriteFile(path, body, 0644))
				}
			case "writable":
				journalOK(t, os.Chmod(path, 0775))
			case "owner":
				journalOK(t, os.Chown(path, 1, 0))
			case "group":
				journalOK(t, os.Chown(path, 0, 1))
			case "hard link":
				journalOK(t, os.Link(path, old))
			}
			if p.intact() {
				t.Fatal("changed freezer still intact")
			}
			if _, _, err := p.state(); err != ErrRecoveryRequired {
				t.Fatalf("read returned %v", err)
			}
			if err := p.write(true); err != ErrRecoveryRequired {
				t.Fatalf("write returned %v", err)
			}
			checkFile(t, f.request, "0\n")
			if change == "replacement" {
				switch target {
				case "request":
					checkFile(t, old, "0\n")
					return // A fresh pin may accept a different regular control file.
				case "events":
					return
				case "group":
					checkFile(t, old+"/cgroup.freeze", "0\n")
				}
			}
			if next, err := pinUpgradeFreezer(f.root, f.device, f.inode); next != nil || err != ErrRecoveryRequired {
				t.Fatalf("changed object admitted on fresh open: %v", err)
			}
		})
	}
}
