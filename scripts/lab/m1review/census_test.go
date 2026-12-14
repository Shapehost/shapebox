package m1review

import (
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

const helperPath = "/system.slice/shapebox-helper.service"
const persistentLeaf = helperPath + "/persistent/0123456789abcdef0123456789abcdef"
const smokeLeaf = helperPath + "/smoke/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func process(proc fstest.MapFS, pid int, comm, group string) {
	dir := strconv.Itoa(pid) + "/"
	proc[dir+"comm"] = &fstest.MapFile{Data: []byte(comm + "\n")}
	proc[dir+"cgroup"] = &fstest.MapFile{Data: []byte("0::" + group + "\n")}
	if comm == "firecracker" || comm == "jailer" {
		stat := fmt.Sprintf("%d (%s) S 1 2 3 0 -1 4 5 6 7 8 9 10 11 12 20 0 2 0 777", pid, comm)
		proc[dir+"stat"] = &fstest.MapFile{Data: []byte(stat + strings.Repeat(" 0", 30) + "\n")}
	}
}

func procFixture() fstest.MapFS {
	proc := fstest.MapFS{"self": {Mode: fs.ModeSymlink, Data: []byte("1")}}
	process(proc, 1, "systemd", "/init.scope")
	process(proc, 2, "kworker/2:1 (x)", "/")
	process(proc, 3, "node-agent", helperPath+"/supervisor")
	process(proc, 9, "firecracker", persistentLeaf)
	process(proc, 100, "jailer", smokeLeaf)
	return proc
}

func TestPersistentCensus(t *testing.T) {
	proc := procFixture()
	want := VMM{PID: 9, StartTicks: 777, Cgroup: "/sys/fs/cgroup" + persistentLeaf}
	got, err := PersistentCensus(proc)
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("got %+v, %v", got, err)
	}
	for i := 10; i < 80; i++ {
		process(proc, i, "firecracker", fmt.Sprintf("%s/persistent/%032x", helperPath, i))
	}
	got, err = PersistentCensus(proc)
	if err != nil || len(got) != 71 || got[0] != want {
		t.Fatalf("incomplete census: %d processes, %v", len(got), err)
	}
	for i, vm := range got[1:] {
		if vm.PID != i+10 || vm.StartTicks != 777 || vm.Cgroup != fmt.Sprintf("%s/persistent/%032x", hostruntime.DelegatedCgroupRoot, i+10) {
			t.Fatal("wrong process identity or order", vm)
		}
	}
	// A failure beyond the old 64-entry display must discard all observations.
	delete(proc, "79/comm")
	refuseCensus(t, proc)
}

func refuseCensus(t *testing.T, proc fs.FS) {
	t.Helper()
	got, err := PersistentCensus(proc)
	if got != nil || err != errCensus {
		t.Fatalf("expected no data and census error, got %+v, %v", got, err)
	}
}

func TestCensusRequiresVisibleInitEvenWithoutPersistentVM(t *testing.T) {
	proc := fstest.MapFS{}
	process(proc, 101, "firecracker", smokeLeaf)
	refuseCensus(t, proc)
	process(proc, 1, "systemd", "/init.scope")
	if got, err := PersistentCensus(proc); err != nil || len(got) != 0 {
		t.Fatal("smoke-only census", got, err)
	}
}

func TestCensusRequiresCompleteProcessReads(t *testing.T) {
	refuseCensus(t, nil)
	refuseCensus(t, fstest.MapFS{})
	refuseCensus(t, fstest.MapFS{".": {Data: []byte("not a directory")}})
	for _, pid := range []string{"0", "09", "4194304", strings.Repeat("9", 30)} {
		proc := procFixture()
		proc[pid+"/comm"] = &fstest.MapFile{Data: []byte("other\n")}
		refuseCensus(t, proc)
	}
	proc := procFixture()
	proc["12"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("9")}
	refuseCensus(t, proc)
	for _, name := range []string{"1/comm", "2/cgroup", "3/comm", "9/comm", "9/stat", "9/cgroup", "100/stat", "100/cgroup"} {
		t.Run(name, func(t *testing.T) {
			proc := procFixture()
			file := proc[name]
			file.Data = file.Data[:len(file.Data)-1]
			refuseCensus(t, proc)
			delete(proc, name)
			refuseCensus(t, proc)
		})
	}
	for _, comm := range []string{"", " ", "jailer-v1", "firecracker-x", "private\nextra", "name\x00", strings.Repeat("x", 256)} {
		proc := procFixture()
		process(proc, 75, comm, "/")
		refuseCensus(t, proc)
	}
}

func TestCensusRejectsPersistentJailer(t *testing.T) {
	proc := procFixture()
	// The launcher can have the same PID, start ticks and leaf as the VMM.
	process(proc, 9, "jailer", persistentLeaf)
	refuseCensus(t, proc)
}

func TestCensusRejectsUnknownPlacement(t *testing.T) {
	for _, group := range []string{"/", helperPath, helperPath + "/supervisor", helperPath + "/smoke", helperPath + "/smoke-extra",
		smokeLeaf + "/sub", smokeLeaf + "1", persistentLeaf + "/", persistentLeaf + " (deleted)",
		helperPath + "/other/" + strings.Repeat("f", 32), "/foreign" + persistentLeaf,
		strings.Replace(persistentLeaf, "shapebox", "agents-cloud", 1), persistentLeaf + "\n0::" + smokeLeaf,
		"/../" + persistentLeaf, strings.TrimPrefix(persistentLeaf, "/"), "/" + strings.Repeat("a", 4096)} {
		proc := procFixture()
		process(proc, 100, "jailer", group)
		refuseCensus(t, proc)
	}
	for _, group := range []string{helperPath, persistentLeaf, smokeLeaf} {
		proc := procFixture()
		process(proc, 7, "unexpected", group)
		refuseCensus(t, proc)
	}
	proc := procFixture()
	process(proc, 1, "firecracker", persistentLeaf)
	refuseCensus(t, proc)
}

func TestCensusChecksStatIdentityAndCompleteness(t *testing.T) {
	for _, pair := range [][2]string{{"9 (", "19 ("}, {"firecracker", "jailer"}, {" S ", " Z "}, {" S ", " XX "},
		{" 777 ", " 0 "}, {" 777 ", " 007 "}, {" 777 ", " -2 "}, {" 777 ", " 18446744073709551616 "},
		{" 777 ", " "}, {" 777 ", " 777 0 "}, {" 777 ", " abc "}, {" 777 ", " - "}} {
		proc := procFixture()
		f := proc["9/stat"]
		f.Data = []byte(strings.Replace(string(f.Data), pair[0], pair[1], 1))
		refuseCensus(t, proc)
	}
}

type changingProc struct {
	fstest.MapFS
	opens    int
	denyComm bool
}

func (p *changingProc) Open(name string) (fs.File, error) {
	if name == "9/stat" {
		p.opens++
		if p.opens == 2 {
			f := p.MapFS[name]
			f.Data = []byte(strings.Replace(string(f.Data), " 777 ", " 778 ", 1))
		}
	}
	if name == "2/comm" && p.denyComm {
		return nil, fs.ErrPermission
	}
	return p.MapFS.Open(name)
}

func TestCensusRejectsPIDReuseAndUnreadableComm(t *testing.T) {
	refuseCensus(t, &changingProc{MapFS: procFixture()})
	refuseCensus(t, &changingProc{MapFS: procFixture(), denyComm: true})
}
