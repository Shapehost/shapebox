//go:build linux

package m3teardown

import (
	"os"
	"strings"
	"testing"
)

// labHelperCgroup is what /proc/<helper MainPID>/cgroup reads on lab02 for
// the 18 November helper (its helper.json sets smoke_profile_file), written
// out literally rather than taken from the code under test.
const labHelperCgroup = "/system.slice/agents-cloud-helper.service/supervisor"

func (f *fixture) setCgroup(pid int, cg string) {
	p := f.host.procs[pid]
	p.Cgroup = cg
	f.host.procs[pid] = p
}

// TestPlanAcceptsLab02DelegatedHelper is the 19 November refusal: the tool
// built from 2043a18d expected the helper in its unit cgroup and refused
// "agents-cloud-helper.service main process … is not the exact service
// identity" for the real helper, which sits in its supervisor leaf.
func TestPlanAcceptsLab02DelegatedHelper(t *testing.T) {
	f := newFixture(t)
	f.setCgroup(helperPID, labHelperCgroup)
	sha, m, err := f.plan(RevocationRevoked, "")
	if err != nil {
		t.Fatalf("plan refused the lab02 helper shape: %v", err)
	}
	if !m.HelperDelegated || m.Services[HelperUnit].Cgroup != labHelperCgroup || m.HelperConfigSHA256 != digest([]byte(installedHelperConfig)) {
		t.Fatalf("manifest helper binding %v %+v %s", m.HelperDelegated, m.Services[HelperUnit], m.HelperConfigSHA256)
	}
	for _, u := range []string{CPUnit, NodeUnit} {
		if m.Services[u].Cgroup != "/system.slice/"+u {
			t.Fatalf("%s identity loosened: %s", u, m.Services[u].Cgroup)
		}
	}
	r, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertTornDown(r, DatabaseKeep)
}

// TestPlanAcceptsUndelegatedHelper: without smoke_profile_file the helper
// never leaves its unit cgroup, and that is then the only accepted place.
func TestPlanAcceptsUndelegatedHelper(t *testing.T) {
	f := newFixture(t)
	f.setHelperConfig(strings.Replace(installedHelperConfig, `  "smoke_profile_file": "/etc/agents-cloud-services/smoke-profile.json",`+"\n", "", 1), false)
	f.setCgroup(helperPID, "/system.slice/"+HelperUnit)
	sha, m, err := f.plan(RevocationRevoked, "")
	if err != nil {
		t.Fatal(err)
	}
	if m.HelperDelegated || m.Services[HelperUnit].Cgroup != "/system.slice/"+HelperUnit {
		t.Fatalf("manifest helper binding %v %+v", m.HelperDelegated, m.Services[HelperUnit])
	}
	// Every apply guard (including the one after each service stop) enforces
	// the manifest's undelegated identity, not the delegated one.
	r, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertTornDown(r, DatabaseKeep)
}

func TestHelperCgroupLookalikesRefused(t *testing.T) {
	unitCG := "/system.slice/" + HelperUnit
	noProfile := strings.Replace(installedHelperConfig, `  "smoke_profile_file": "/etc/agents-cloud-services/smoke-profile.json",`+"\n", "", 1)
	same := func(f *fixture, pid int, cg string) Process {
		p := f.host.procs[helperPID]
		p.PID, p.StartTicks, p.Cgroup = pid, uint64(pid)*10, cg
		return p
	}
	cases := map[string]func(f *fixture){
		"supervisor2":             func(f *fixture) { f.setCgroup(helperPID, unitCG+"/supervisor2") },
		"supervisor prefix":       func(f *fixture) { f.setCgroup(helperPID, unitCG+"/super") },
		"deeper under supervisor": func(f *fixture) { f.setCgroup(helperPID, labHelperCgroup+"/x") },
		"smoke child":             func(f *fixture) { f.setCgroup(helperPID, unitCG+"/smoke") },
		"persistent child":        func(f *fixture) { f.setCgroup(helperPID, unitCG+"/persistent") },
		"sibling unit supervisor": func(f *fixture) {
			f.setCgroup(helperPID, "/system.slice/agents-cloud-helper2.service/supervisor")
		},
		"node unit supervisor":          func(f *fixture) { f.setCgroup(helperPID, "/system.slice/"+NodeUnit+"/supervisor") },
		"other slice":                   func(f *fixture) { f.setCgroup(helperPID, "/user.slice/agents-cloud-helper.service/supervisor") },
		"unit cgroup while profile set": func(f *fixture) { f.setCgroup(helperPID, unitCG) },
		"supervisor without profile": func(f *fixture) {
			f.setHelperConfig(noProfile, false)
			f.setCgroup(helperPID, labHelperCgroup)
		},
		"different pid in supervisor": func(f *fixture) {
			f.host.extra = []Process{same(f, 5010, labHelperCgroup)}
		},
		"main pid in unit, other pid in supervisor": func(f *fixture) {
			f.setCgroup(helperPID, unitCG)
			f.host.extra = []Process{same(f, 5011, labHelperCgroup)}
		},
		"main pid elsewhere, look-alike in supervisor": func(f *fixture) {
			f.setCgroup(helperPID, "/system.slice/other.service")
			f.host.extra = []Process{same(f, 5012, labHelperCgroup)}
		},
		"supervisor process with other exe": func(f *fixture) {
			p := same(f, 5013, labHelperCgroup)
			p.Exe, p.Cmdline = "/usr/bin/sleep", []string{"sleep", "1"}
			f.host.extra = []Process{p}
		},
		"helper gid differs": func(f *fixture) {
			p := f.host.procs[helperPID]
			p.GIDs = []uint32{0, 0, 0, 0}
			f.host.procs[helperPID] = p
		},
		"helper uid differs": func(f *fixture) {
			p := f.host.procs[helperPID]
			p.UIDs = []uint32{0, 0, 0, NodeUID}
			f.host.procs[helperPID] = p
		},
		"helper exe hash": func(f *fixture) { f.host.exeSHA[helperPID] = strings.Repeat("0", 64) },
		"helper cmdline": func(f *fixture) {
			p := f.host.procs[helperPID]
			p.Cmdline = append(append([]string(nil), p.Cmdline...), "--extra")
			f.host.procs[helperPID] = p
		},
		"cp in supervisor child":   func(f *fixture) { f.setCgroup(cpPID, "/system.slice/"+CPUnit+"/supervisor") },
		"node in supervisor child": func(f *fixture) { f.setCgroup(nodePID, "/system.slice/"+NodeUnit+"/supervisor") },
		"profile other path": func(f *fixture) {
			f.setHelperConfig(strings.Replace(installedHelperConfig, "/etc/agents-cloud-services/smoke-profile.json", "/etc/agents-cloud-input/smoke-profile.json", 1), true)
		},
		"profile empty string": func(f *fixture) {
			f.setHelperConfig(strings.Replace(installedHelperConfig, `"/etc/agents-cloud-services/smoke-profile.json"`, `""`, 1), true)
		},
		"profile null": func(f *fixture) {
			f.setHelperConfig(strings.Replace(installedHelperConfig, `"/etc/agents-cloud-services/smoke-profile.json"`, `null`, 1), true)
		},
		// encoding/json matches struct fields case-insensitively, so the helper
		// would still delegate; the tool reads the key exactly, expects the unit
		// cgroup and refuses the delegated helper.
		"profile key in other case": func(f *fixture) {
			f.setHelperConfig(strings.Replace(installedHelperConfig, `"smoke_profile_file"`, `"Smoke_Profile_File"`, 1), true)
		},
		"profile duplicate key, last wrong": func(f *fixture) {
			f.setHelperConfig(strings.Replace(installedHelperConfig, `"socket_gid"`, `"smoke_profile_file": "/tmp/p.json", "socket_gid"`, 1), true)
		},
		"profile not a string": func(f *fixture) {
			f.setHelperConfig(strings.Replace(installedHelperConfig, `"/etc/agents-cloud-services/smoke-profile.json"`, `true`, 1), true)
		},
		"helper config not journaled bytes": func(f *fixture) {
			// Same key, different bytes than service-apply recorded.
			f.file(HelperConfig, installedHelperConfig+"\n", 0o600)
		},
		"profile key but no installed profile": func(f *fixture) { f.setHelperConfig(installedHelperConfig, false) },
		"installed profile but no key": func(f *fixture) {
			f.setHelperConfig(noProfile, true)
			f.setCgroup(helperPID, unitCG)
		},
		"helper config readable": func(f *fixture) { os.Chmod(f.env.path(HelperConfig), 0o644) },
		"helper config missing":  func(f *fixture) { os.Remove(f.env.path(HelperConfig)) },
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			m(f)
			_, _, err := f.plan(RevocationRevoked, "")
			if err == nil {
				t.Fatal("plan accepted")
			}
			t.Log(err)
			if ok, _ := exists(f.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("refused plan wrote a manifest")
			}
		})
	}
}

// TestApplyRechecksDelegatedHelper: the delegated identity bound in the
// manifest is what every apply guard enforces.
func TestApplyRechecksDelegatedHelper(t *testing.T) {
	for name, cg := range map[string]string{
		"helper back in unit cgroup": "/system.slice/" + HelperUnit,
		"helper in supervisor2":      "/system.slice/" + HelperUnit + "/supervisor2",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			sha := f.mustPlan(RevocationRevoked, "")
			f.setCgroup(helperPID, cg)
			if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "not the exact service identity") {
				t.Fatalf("apply accepted or refused for another reason: %v", err)
			}
			if f.host.stops[NodeUnit]+f.host.stops[HelperUnit]+f.host.stops[CPUnit] != 0 {
				t.Fatal("a service was stopped")
			}
			f.nothingMoved()
		})
	}
	// A manifest whose identities agree with a flipped delegation flag, or whose
	// helper.json hash is not its own inventory's, is refused before anything
	// runs, even when the live helper matches that forged identity.
	forge := func(t *testing.T, f *fixture, edit func(*Manifest)) string {
		var m Manifest
		if err := f.env.readPrivate(StateDir+"/"+manifestName, &m); err != nil {
			t.Fatal(err)
		}
		edit(&m)
		os.Remove(f.env.path(StateDir + "/" + manifestName))
		if err := f.env.writeNew(StateDir+"/"+manifestName, &m); err != nil {
			t.Fatal(err)
		}
		r, _ := f.env.fileRecord(StateDir+"/"+manifestName, f.env.rootOnly())
		return r.SHA256
	}
	for name, c := range map[string]struct {
		edit func(*Manifest)
		cg   string
	}{
		"undelegated identity on delegated config": {func(m *Manifest) {
			m.HelperDelegated, m.Services = false, serviceIdentities(m.CPAccount, false)
		}, "/system.slice/" + HelperUnit},
		"helper config hash not inventoried": {func(m *Manifest) {
			m.HelperConfigSHA256 = digest([]byte(`{"socket_path":"/run/agents-cloud-helper/helper.sock"}`))
		}, labHelperCgroup},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.mustPlan(RevocationRevoked, "")
			sha := forge(t, f, c.edit)
			f.setCgroup(helperPID, c.cg)
			if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), "manifest helper configuration binding differs") {
				t.Fatalf("apply accepted a manifest whose helper binding disagrees with its inventory: %v", err)
			}
			f.nothingMoved()
		})
	}
	t.Run("manifest delegation flipped", func(t *testing.T) {
		f := newFixture(t)
		f.mustPlan(RevocationRevoked, "")
		var m Manifest
		if err := f.env.readPrivate(StateDir+"/"+manifestName, &m); err != nil {
			t.Fatal(err)
		}
		m.HelperDelegated = false
		os.Remove(f.env.path(StateDir + "/" + manifestName))
		if err := f.env.writeNew(StateDir+"/"+manifestName, &m); err != nil {
			t.Fatal(err)
		}
		r, _ := f.env.fileRecord(StateDir+"/"+manifestName, f.env.rootOnly())
		if _, err := f.apply(r.SHA256); err == nil || !strings.Contains(err.Error(), "service identities differ") {
			t.Fatalf("apply accepted a manifest whose delegation disagrees with its identities: %v", err)
		}
		f.nothingMoved()
	})
}

// TestHelperStopRequiresNoDelegatedResidue: after 02-helper-stop no process
// may remain anywhere under the helper unit cgroup, including its
// supervisor leaf.
func TestHelperStopRequiresNoDelegatedResidue(t *testing.T) {
	f := newFixture(t)
	sha := f.mustPlan(RevocationRevoked, "")
	f.env.Fault = func(point string) error {
		if point == stepHelperStop+":after-stop" {
			f.host.procs[5020] = Process{PID: 5020, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, StartTicks: 50200, Exe: "/usr/bin/sleep", Cgroup: labHelperCgroup}
		}
		return nil
	}
	if _, err := f.apply(sha); err == nil || !strings.Contains(err.Error(), HelperUnit+" process 5020 remains") {
		t.Fatalf("apply did not refuse a process left in the supervisor leaf: %v", err)
	}
}

// TestInstallBindingBindsParsedHelperConfig: the helper.json bytes that decided
// the expected cgroup must be the bytes the install journal records, even if
// the file were replaced between that read and the inventory.
func TestInstallBindingBindsParsedHelperConfig(t *testing.T) {
	f := newFixture(t)
	_, m, err := f.plan(RevocationRevoked, "")
	if err != nil {
		t.Fatal(err)
	}
	// installBinding appends the secret inputs it finds; start each call afresh.
	m.InstallSecretInputs = nil
	if err = f.env.installBinding(m); err != nil {
		t.Fatalf("binding of the planned manifest: %v", err)
	}
	m.InstallSecretInputs = nil
	m.HelperConfigSHA256 = digest([]byte(`{"socket_path":"/run/agents-cloud-helper/helper.sock"}`))
	if err = f.env.installBinding(m); err == nil || !strings.Contains(err.Error(), "helper configuration is not the one the install journal records") {
		t.Fatalf("parsed helper configuration not bound to the journal: %v", err)
	}
}

// TestPlanRepeatsOnRefusedPlanLeftovers: the 19 November refused plan left the
// state directory with its empty lock. A later plan accepts exactly that.
func TestPlanRepeatsOnRefusedPlanLeftovers(t *testing.T) {
	f := newFixture(t)
	f.setCgroup(helperPID, "/system.slice/"+HelperUnit)
	if _, _, err := f.plan(RevocationRevoked, ""); err == nil || !strings.Contains(err.Error(), "is not the exact service identity") {
		t.Fatalf("first plan: %v", err)
	}
	names, err := os.ReadDir(f.env.path(StateDir))
	if err != nil || len(names) != 1 || names[0].Name() != lockName {
		t.Fatalf("a refused plan left %v %v", names, err)
	}
	lock, _, err := f.env.stat(StateDir + "/" + lockName)
	if err != nil || lock.Size != 0 || lock.Mode != 0o600 {
		t.Fatalf("lock %+v %v", lock, err)
	}
	f.setCgroup(helperPID, labHelperCgroup)
	sha, _, err := f.plan(RevocationRevoked, "")
	if err != nil {
		t.Fatalf("plan on the refused plan's leftovers: %v", err)
	}
	r, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertTornDown(r, DatabaseKeep)
}
