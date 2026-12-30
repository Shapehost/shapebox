package serviceinstall

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func rollbackGroupTree(t *testing.T, node, helper, forwarding bool) (*os.File, uint64, [5]uint64) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.Open(dir)
	journalOK(t, err)
	t.Cleanup(func() { root.Close() })
	var ids [5]uint64
	var st unix.Stat_t
	journalOK(t, unix.Fstat(int(root.Fd()), &st))
	ids[0] = st.Ino
	device := uint64(st.Dev)
	for i, path := range []string{"/system.slice", nodeMemoryCgroup, helperMemoryCgroup, "/system.slice/" + networkUnitName} {
		if i == 1 && !node || i == 2 && !helper || i == 3 && !forwarding {
			continue
		}
		p := dir + path
		journalOK(t, os.Mkdir(p, 0755))
		journalOK(t, unix.Stat(p, &st))
		ids[1+i] = st.Ino
		populated := "0"
		if i == 0 {
			populated = "1"
		}
		for name, value := range map[string]string{
			"cgroup.type": "domain\n", "cgroup.freeze": "0\n",
			"cgroup.events": "populated " + populated + "\nfrozen 0\n",
			"cgroup.procs":  "", "cgroup.threads": "",
		} {
			journalOK(t, os.WriteFile(p+"/"+name, []byte(value), 0644))
		}
	}
	return root, device, ids
}

func TestRollbackGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	for _, name := range []string{
		"both present", "node absent", "helper absent", "both absent", "empty slice",
		"nil root", "closed root", "wrong device", "delegated root", "nonroot controller",
		"missing slice", "slice symlink", "delegated slice", "slice threaded", "slice freezing", "slice frozen", "slice malformed",
		"node missing", "helper missing", "node unexpected", "helper unexpected", "node wrong path", "helper wrong path",
		"node populated", "helper populated", "process", "thread", "threaded", "freezing", "frozen", "subgroup",
		"helper service gid", "node service gid", "helper event service gid", "delegated helper", "wrong helper uid", "wrong helper gid",
		"helper freeze owner", "node freeze group", "slice freeze writable", "slice events writable", "helper events link",
		"node symlink", "events symlink", "events missing", "threads missing", "trailing bytes",
	} {
		t.Run(name, func(t *testing.T) {
			node, helper := nodeMemoryCgroup, helperMemoryCgroup
			if name == "node absent" || name == "both absent" || name == "node unexpected" {
				node = ""
			}
			if name == "helper absent" || name == "both absent" || name == "helper unexpected" {
				helper = ""
			}
			root, device, want := rollbackGroupTree(t,
				node != "" && name != "node missing" || name == "node unexpected",
				helper != "" && name != "helper missing" || name == "helper unexpected", false)
			dir := root.Name()
			write := func(path, value string) {
				t.Helper()
				journalOK(t, os.WriteFile(dir+path, []byte(value), 0644))
			}
			link := func(path string) {
				t.Helper()
				journalOK(t, os.Rename(dir+path, dir+"/original"))
				journalOK(t, os.Symlink(dir+"/original", dir+path))
			}
			valid := false
			switch name {
			case "both present", "node absent", "helper absent", "both absent":
				valid = true
			case "empty slice":
				valid = true
				write("/system.slice/cgroup.events", "populated 0\nfrozen 0\n")
			case "nil root":
				root = nil
			case "closed root":
				journalOK(t, root.Close())
			case "wrong device":
				device++
			case "delegated root":
				journalOK(t, os.Chmod(dir, 0775))
			case "nonroot controller":
				write("/memory.max", "max\n")
			case "missing slice":
				journalOK(t, os.Rename(dir+"/system.slice", dir+"/other"))
				node, helper = "", ""
			case "slice symlink":
				link("/system.slice")
			case "delegated slice":
				journalOK(t, os.Chmod(dir+"/system.slice", 0775))
			case "slice threaded":
				write("/system.slice/cgroup.type", "domain threaded\n")
			case "slice freezing":
				write("/system.slice/cgroup.freeze", "1\n")
			case "slice frozen":
				write("/system.slice/cgroup.events", "populated 1\nfrozen 1\n")
			case "slice malformed":
				write("/system.slice/cgroup.events", "frozen 0\n")
			case "node wrong path":
				node = helperMemoryCgroup
			case "helper wrong path":
				helper = helperMemoryCgroup + "/"
			case "node populated":
				write(node+"/cgroup.events", "populated 1\nfrozen 0\n")
			case "helper populated":
				write(helper+"/cgroup.events", "populated 1\nfrozen 0\n")
			case "process":
				write(helper+"/cgroup.procs", "1000\n")
			case "thread":
				write(node+"/cgroup.threads", "1001\n")
			case "threaded":
				write(helper+"/cgroup.type", "threaded\n")
			case "freezing":
				write(node+"/cgroup.freeze", "1\n")
			case "frozen":
				write(helper+"/cgroup.events", "populated 0\nfrozen 1\n")
			case "subgroup":
				journalOK(t, os.Mkdir(dir+helper+"/supervisor", 0755))
			case "helper service gid":
				journalOK(t, os.Chown(dir+helper, 0, int(GID)))
				valid = true
			case "node service gid":
				journalOK(t, os.Chown(dir+node, 0, int(GID)))
			case "helper event service gid":
				journalOK(t, os.Chown(dir+helper+"/cgroup.events", 0, int(GID)))
			case "delegated helper":
				journalOK(t, os.Chmod(dir+helper, 0775))
			case "wrong helper uid", "wrong helper gid":
				uid, gid := 1, 0
				if name == "wrong helper gid" {
					uid, gid = 0, 1
				}
				journalOK(t, os.Chmod(dir+helper, 0755))
				journalOK(t, os.Chown(dir+helper, uid, gid))
			case "helper freeze owner":
				journalOK(t, os.Chown(dir+helper+"/cgroup.freeze", 1, 0))
			case "node freeze group":
				journalOK(t, os.Chown(dir+node+"/cgroup.freeze", 0, 1))
			case "slice freeze writable":
				journalOK(t, os.Chmod(dir+"/system.slice/cgroup.freeze", 0664))
			case "slice events writable":
				journalOK(t, os.Chmod(dir+"/system.slice/cgroup.events", 0646))
			case "helper events link":
				journalOK(t, os.Link(dir+helper+"/cgroup.events", dir+"/alias"))
			case "node symlink":
				link(node)
			case "events symlink":
				link(helper + "/cgroup.events")
			case "events missing":
				journalOK(t, os.Remove(dir+helper+"/cgroup.events"))
			case "threads missing":
				journalOK(t, os.Remove(dir+node+"/cgroup.threads"))
			case "trailing bytes":
				write(helper+"/cgroup.freeze", "0\n0\n")
			}
			units := rollbackUnits{nodeControl: node, helperControl: helper}
			got, err := rollbackGroups(root, device, units, false)
			if valid {
				if err != nil || got != want {
					t.Fatalf("got %v, %v, want %v", got, err, want)
				}
			} else if err != ErrRecoveryRequired || got != [5]uint64{} {
				t.Fatalf("unexpected rollback observation %v, %v", got, err)
			}
		})
	}
}

func TestRollbackForwardingGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	const group = "/system.slice/" + networkUnitName
	for _, name := range []string{
		"present empty", "absent", "unexpected", "missing", "frozen", "freezing",
		"populated", "process", "thread", "child", "wrong path", "service gid",
		"unmanaged", "unmanaged control", "unmanaged transition",
	} {
		t.Run(name, func(t *testing.T) {
			managed := !strings.HasPrefix(name, "unmanaged")
			root, device, want := rollbackGroupTree(t, true, true, name != "absent" && name != "missing" && name != "unmanaged transition")
			units := rollbackUnits{nodeControl: nodeMemoryCgroup, helperControl: helperMemoryCgroup}
			if managed {
				// A static oneshot can remain active after systemd removes
				// its empty group. Exercise both systemctl observations.
				control := group
				if name == "absent" || name == "unexpected" {
					control = ""
				}
				raw := "Id=" + networkUnitName + "\nLoadState=loaded\nActiveState=active\nSubState=exited\n" +
					"FragmentPath=/etc/systemd/system/" + networkUnitName + "\nUnitFileState=static\n" +
					"DropInPaths=\nMainPID=0\nJob=\nTriggeredBy=\nControlPID=0\nControlGroup=" + control +
					"\nStateChangeTimestampMonotonic=31\n"
				_, _, forwarding := expectedStoppedUnits(Plan{Forwarding: &ForwardingPlan{}})
				var err error
				units.forwardingControl, units.forwardingChanged, err = parseRollbackUnit([]byte(raw), networkUnitName, forwarding)
				journalOK(t, err)
				if units.forwardingControl != control || units.forwardingChanged != 31 {
					t.Fatal("lost forwarding observation")
				}
			}

			dir := root.Name() + group
			write := func(file, value string) {
				t.Helper()
				journalOK(t, os.WriteFile(dir+"/"+file, []byte(value), 0644))
			}
			switch name {
			case "frozen":
				write("cgroup.events", "populated 0\nfrozen 1\n")
			case "freezing":
				write("cgroup.freeze", "1\n")
			case "populated", "unmanaged":
				write("cgroup.events", "populated 1\nfrozen 0\n")
				if !managed {
					want[4] = 0
				}
			case "process":
				write("cgroup.procs", "1000\n")
			case "thread":
				write("cgroup.threads", "1001\n")
			case "child":
				journalOK(t, os.Mkdir(dir+"/child", 0755))
			case "service gid":
				journalOK(t, os.Chown(dir, 0, int(GID)))
			case "wrong path":
				units.forwardingControl = helperMemoryCgroup
			case "unmanaged control":
				units.forwardingControl = group
			case "unmanaged transition":
				units.forwardingChanged = 31
			}
			got, err := rollbackGroups(root, device, units, managed)
			switch name {
			case "present empty", "absent", "unmanaged":
				if err != nil || got != want {
					t.Fatalf("got %v, %v, want %v", got, err, want)
				}
			default:
				if err != ErrRecoveryRequired || got != [5]uint64{} {
					t.Fatalf("unexpected rollback observation %v, %v", got, err)
				}
			}
		})
	}
}
