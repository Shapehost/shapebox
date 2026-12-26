package hostruntime

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Slice U0 of docs/design/node-service-upgrade.md pins the facts the upgrade design
// relies on. Each test names the design section it pins. A test that starts to fail
// means the design's premise changed: update the design before the test.

func upgradeFactGeneration() HostGeneration {
	h := strings.Repeat("a", 64)
	envelope := envelopeFixture()
	envelope.NodeExecutableSHA256 = h
	return HostGeneration{Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdef", MachineIDHash: h, Architecture: "amd64", Kernel: "6.8", CPUIdentitySHA256: h, HelperSHA256: h, ProfileSHA256: h, WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3, CgroupDevice: 4, CgroupInode: 5, PreflightPolicySHA256: h, ResourceEnvelope: &envelope, Artifacts: &RuntimeArtifacts{Architecture: "amd64", Helper: h, Firecracker: h, Jailer: h, Kernel: h, RootFS: h, DataDisk: h}}
}

// TestUpgradeFactOneExecutable pins §1.4.1: the node agent and the helper are one
// executable. A generation is valid only while the resource envelope's node
// executable and the artifact helper both equal the helper hash, so no generation
// can describe a node agent that runs a different binary from its helper.
func TestUpgradeFactOneExecutable(t *testing.T) {
	g := upgradeFactGeneration()
	if !g.valid() {
		t.Fatal("fixture generation invalid")
	}
	other := strings.Repeat("b", 64)
	for name, change := range map[string]func(*HostGeneration){
		"node_executable": func(g *HostGeneration) {
			e := *g.ResourceEnvelope
			e.NodeExecutableSHA256 = other
			g.ResourceEnvelope = &e
		},
		"artifact_helper": func(g *HostGeneration) {
			a := *g.Artifacts
			a.Helper = other
			g.Artifacts = &a
		},
		"helper_only": func(g *HostGeneration) { g.HelperSHA256 = other },
	} {
		t.Run(name, func(t *testing.T) {
			bad := upgradeFactGeneration()
			change(&bad)
			if bad.valid() {
				t.Fatal("generation with split executable accepted")
			}
		})
	}
	// The only consistent helper change moves all three together, and so is a new
	// generation (§1.4.3).
	next := upgradeFactGeneration()
	next.HelperSHA256 = other
	e := *next.ResourceEnvelope
	e.NodeExecutableSHA256 = other
	next.ResourceEnvelope = &e
	a := *next.Artifacts
	a.Helper = other
	next.Artifacts = &a
	if !next.valid() || next.hash() == g.hash() {
		t.Fatal("consistent helper change is not a valid new generation")
	}
}

// TestUpgradeFactGenerationMovesOnHelperRestart pins §1.4.3: a helper restart with the
// same binary gets a new delegated cgroup, and the cgroup inode is part of the
// generation, so even a same-binary restart is a new generation.
func TestUpgradeFactGenerationMovesOnHelperRestart(t *testing.T) {
	g := upgradeFactGeneration()
	restarted := g
	restarted.CgroupInode++
	if !restarted.valid() || restarted.hash() == g.hash() {
		t.Fatal("cgroup inode no longer moves the generation")
	}
}

// TestUpgradeFactSmokeProfileExcludesHelper pins the node half of the §1.4.5 delete
// question. The helper's delete refuses a stopped machine whose recorded profile hash
// differs from its own profile (persistent_delete.go), and the profile hash covers
// every serialized Profile field. The helper's own hash is not one of them, so a
// helper-only change keeps a stopped machine deletable; any change to a field listed
// here (Firecracker, jailer, kernel, root or data image, initrd, runtime profile,
// network mode, ...) makes its delete refuse. Adding a field changes this set and
// must be reviewed against that rule.
func TestUpgradeFactSmokeProfileExcludesHelper(t *testing.T) {
	var keys []string
	ty := reflect.TypeOf(Profile{})
	for i := 0; i < ty.NumField(); i++ {
		f := ty.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		keys = append(keys, name)
	}
	sort.Strings(keys)
	want := []string{"android_boot", "cgroup_root", "data_disk", "firecracker", "gid", "initrd", "jailer", "kernel", "persistent_network_mode", "preview_ports", "qualification_allow_probe_retry", "restricted_network", "rootfs", "runtime_profile", "runtime_profile_sha256", "uid", "version", "workspace"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("profile fields changed; review the delete-after-upgrade rule: %q", keys)
	}
	for _, k := range keys {
		if strings.Contains(k, "helper") || strings.Contains(k, "node") || strings.Contains(k, "agent") {
			t.Fatalf("profile names the executable: %s", k)
		}
	}
	p := Profile{Version: 1, Workspace: "/w", UID: 1, GID: 1}
	q := p
	q.Kernel.SHA256 = strings.Repeat("b", 64)
	if profileHash(p) == profileHash(q) {
		t.Fatal("profile hash ignores an artifact pin")
	}
}

// TestUpgradeFactEnvelopeRefusesForeignNodeExecutable pins the runtime half of §1.4.1
// (resource_envelope_linux.go, resourceNodeIdentity). With a resource envelope the
// helper requires both its own /proc/self/exe and the node process's exe to be the
// installed release file named by the helper hash, and refuses otherwise. Observing
// that needs root, a live node process and the installed path, so this pins the
// source: the release path built from the helper hash, and both SameFile refusals.
func TestUpgradeFactEnvelopeRefusesForeignNodeExecutable(t *testing.T) {
	fset := token.NewFileSet()
	bodies := map[string]string{}
	for _, file := range []string{"resource_envelope_linux.go", "upgrade_controls_linux.go"} {
		f, e := parser.ParseFile(fset, file, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			var b strings.Builder
			if e = printer.Fprint(&b, fset, fn.Body); e != nil {
				t.Fatal(e)
			}
			bodies[fn.Name.Name] = b.String()
		}
	}
	for fn, want := range map[string]string{
		"observeResourceEnvelope": `return observeResourceEnvelopeFor(ctx, c, helperSHA, "/proc/self/exe")`,
		"ObserveUpgradeControls":  `return observeResourceEnvelopeFor(ctx, cfg, helperSHA, "/proc/"+strconv.Itoa(helperPID)+"/exe")`,
	} {
		if !strings.Contains(bodies[fn], want) {
			t.Fatalf("%s changed helper executable source, review §1.4.1", fn)
		}
	}
	if strings.Count(bodies["observeResourceEnvelopeFor"], "resourceNodeIdentity(helperSHA, helperExe)") != 2 {
		t.Fatal("both node observations must check the same helper executable")
	}
	body := bodies["resourceNodeIdentity"]
	for _, want := range []string{
		`if !digestPattern.MatchString(helperSHA) {`,
		`expected, e := hostpath.Join("/opt/shapebox-services/releases", helperSHA, "node-agent")`,
		`installed, e := os.Stat(expected)`,
		`self, e := os.Stat(helperExe)`,
		`if e != nil || !os.SameFile(installed, self) {`,
		`return out, errors.New("helper is not the approved installed release")`,
		`exe, e := unix.Openat(dir, "exe", unix.O_RDONLY|unix.O_CLOEXEC, 0)`,
		`if e != nil || !os.SameFile(installed, info) {`,
		`return out, errors.New("node executable differs from helper")`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("resourceNodeIdentity no longer contains %q; review §1.4.1", want)
		}
	}
}
