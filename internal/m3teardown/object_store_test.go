package m3teardown

import (
	"strings"
	"testing"
)

// labObjectStoreArgv is the argv of lab02's pre-existing local object store
// (agents-cloud-local-object-store.service, UID/GID 61003): the ExecStart that
// scripts/lab/prepare_local_object_store.py writes, with its BIND path filled
// in, written out literally rather than taken from the code under test. The
// lab02 provisioning of 16 November created that service; the M3 installation
// never touched it, and this teardown records it as an unrelated unit
// (plan.go, checkUnrelated) and leaves it running. A scripts/lab test keeps this
// string equal to the prepare script's ExecStart.
const labObjectStoreArgv = "/usr/local/bin/agents-cloud-local-store-weed mini -dir=/var/lib/agents-cloud-local-store -ip=127.0.0.1 -ip.bind=127.0.0.1 -bucket=ac-snapshot-lab -webdav=false -admin.ui=false -admin.port=12535 -admin.port.grpc=22535 -admin.port.legacy=0 -metricsPort=0 -master.port=9333 -master.port.grpc=19333 -volume.port=9340 -volume.port.grpc=19340 -volume.port.public=0 -filer.port=8888 -filer.port.grpc=18888 -filer.port.public=0 -s3.port=8333 -s3.port.grpc=18333 -s3.port.https=0 -s3.port.iceberg=0 -s3.port.lance=0 -debug=false"

func labObjectStoreProcess() Process {
	ids := []uint32{ObjectStoreU, ObjectStoreU, ObjectStoreU, ObjectStoreU}
	return Process{PID: 1011, PPID: 1, UIDs: ids, GIDs: append([]uint32(nil), ids...), Exe: "/usr/local/bin/agents-cloud-local-store-weed",
		Cmdline: strings.Fields(labObjectStoreArgv), Cgroup: "/system.slice/" + ObjectStoreUnit}
}

// TestObjectStoreIsNotOwned: the process guard leaves the lab02 object store,
// exactly as it runs, alone; it would treat the same process as owned if it
// carried any installation identity, cgroup or path.
func TestObjectStoreIsNotOwned(t *testing.T) {
	cp := cpAccount(labCPID, labCPID)
	if r := ownedReason(labObjectStoreProcess(), false, cp); r != "" {
		t.Fatalf("object store treated as owned: %s", r)
	}
	for _, cg := range ownedCgroups {
		if cgroupUnder("/system.slice/"+ObjectStoreUnit, cg) {
			t.Fatalf("object store cgroup under owned %s", cg)
		}
	}
	cases := map[string]func(p *Process){
		"node uid":              func(p *Process) { p.UIDs[2] = NodeUID },
		"cp gid":                func(p *Process) { p.GIDs[0] = labCPID },
		"cp uid":                func(p *Process) { p.UIDs[1] = labCPID },
		"forward gid":           func(p *Process) { p.GIDs[3] = ForwardGID },
		"node unit cgroup":      func(p *Process) { p.Cgroup = "/system.slice/" + NodeUnit + "/x" },
		"runtime cgroup":        func(p *Process) { p.Cgroup = "/agents-cloud-m0/vm" },
		"forward user slice":    func(p *Process) { p.Cgroup = "/user.slice/user-999.slice/session-1.scope" },
		"exe under release":     func(p *Process) { p.Exe = ReleaseRoot + "/weed" },
		"argv names node mount": func(p *Process) { p.Cmdline = append(p.Cmdline, "-dir="+MountTarget) },
		"argv names data root":  func(p *Process) { p.Cmdline[2] = "-dir=" + RuntimeRoot },
	}
	for name, mutate := range cases {
		p := labObjectStoreProcess()
		mutate(&p)
		if ownedReason(p, false, cp) == "" {
			t.Errorf("%s: look-alike not treated as owned", name)
		}
	}
}
