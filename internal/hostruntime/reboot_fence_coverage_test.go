package hostruntime

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// nonOwnerLockSites lists every function in the module, other than functions
// that apply recoveryAdmissionFence after locking, that acquires an advisory
// lock. Each entry states why it is not an ordinary owner-workspace writer.
// A new lock primitive anywhere in the module fails the guard until it either
// applies the fence or is classified here.
var nonOwnerLockSites = map[string]string{
	"internal/serviceinstall/upgrade_verify_reboot_linux.go:rebootReadback.lockInstallation":                      "exclusive service installation DATA lock for recovery and readback, outside owner workspaces",
	"internal/serviceinstall/upgrade_owner_lease_linux.go:lockUpgradeServiceOwner":                                "supervisor and diagnostic exclusion on the same pre-existing service-owner.lock, no owner workspace writes",
	"internal/serviceinstall/upgrade_genesis_ins01vm_linux.go:probeINS01VMData":                                   "disposable installation DATA contention and release probe, no owner workspace writes",
	"internal/serviceinstall/upgrade_cycle_ins01vm_linux.go:ins01VMFirst.inspectCycle":                            "disposable VM inspection of the pinned service-agent directory across one exec cycle, no owner workspace writes",
	"internal/serviceinstall/upgrade_owner_ins01vm_linux.go:ins01VMFirst.compareOwner":                            "disposable VM contention probe on the pinned service-owner.lock, no owner workspace writes",
	"internal/serviceinstall/upgrade_ins01_launch_generation_ins01vm_linux.go:ins01GenerationPin.read":            "disposable VM health-directory lock serializes generation observations, outside owner workspaces",
	"internal/serviceinstall/upgrade_ins01_launch_rollback_worker_ins01vm_linux.go:ins01SettlementWorker.acquire": "disposable VM settlement holds the pinned service-agent directory to exclude exec cycles, outside owner workspaces",
	"internal/serviceinstall/upgrade_ins01_recovery_owner_ins01vm_linux.go:ins01CrashWorker":                      "disposable VM recovery holds the pinned service-agent directory across controlled node startup, outside owner workspaces",
	"internal/serviceinstall/upgrade_reboot_owner_linux.go:rebootReview.withFiles":                                "fresh boot recovery excludes workers on the pinned service-agent directory, outside owner workspaces",
	"internal/hostruntime/fleet_handoff_linux.go:FleetHandoff.ClaimFleet":                                         "installer handoff of the existing host-global fleet identity lease, no workspace access",
	"internal/serviceinstall/upgrade_operator_pin.go:operatorPinStore.lock":                                       "independent rollback confirmation digest directory outside installation DATA and owner workspaces",
	"internal/serviceinstall/upgrade_inventory_pins.go:inventoryPins.lock":                                        "independent inventory custodian digest directory outside installation DATA and owner workspaces",
	"internal/serviceinstall/upgrade_agent_lock_linux.go:pinUpgradeAgentLock":                                     "existing service-agent/lock for stopped identity review under installation DATA",
	"internal/hostruntime/persistent_linux.go:persistentLock":                                                     "primitive; callers are checked: fleet-directory locks or persistentProfileLock",
	"internal/hostruntime/persistent_linux.go:persistentLockAt":                                                   "primitive below a pinned workspace (SEC-90 slice 5f); only persistentProfileLockAt calls it",
	"internal/hostruntime/lookup.go:lookup":                                                                       "read-only smoke receipt lookup; writes nothing under the lock",
	"internal/hostruntime/fleet_start_gate_linux.go:takeFleetStartLock":                                           "host-global fleet identity lock under /run, not a workspace",
	"internal/hostruntime/network_linux.go:smokeNetwork.preflight":                                                "host-global helper network lock under /run",
	"internal/hostruntime/network_pool_linux.go:poolLock":                                                         "host-global helper network lock under /run",
	"internal/hostruntime/checkpoint_recovery_probe_linux.go:checkpointProbePoolLock":                             "existing network ownership lock file, not a workspace",
	"internal/hostruntime/reboot_inventory_linux.go:recoveryInventorySnapshot.walk":                               "recovery inventory: shared locks exclude ordinary writers",
	"internal/hostruntime/reboot_inventory_linux.go:inspectRecoveryInventoryWithStamp":                            "recovery inventory: shared locks on registered ancestors",
	"internal/hostruntime/reboot_retirement_executor_linux.go:retireRegisteredRootWithPreparation":                "recovery executor: configured recovery state directory",
	"internal/hostruntime/reboot_collection_linux.go:collectRegisteredRoot":                                       "recovery collection: configured recovery state directory; requires an existing root fence",
	"internal/hostruntime/reboot_collection_linux.go:advanceRebootCollection":                                     "recovery collection: exclusive lock on a registered root of a fenced, retired or a cleaned ordinary owner; never an ordinary owner writer",
	// Outside hostruntime. Only the checkpoint store lives inside an owner
	// workspace. Its lock serializes store handles; it is not the owner lock.
	// Every store mutation additionally requires a checkpoint.OwnerLock that
	// the kernel proves is the held owner workspace lock (CKP-16; see
	// TestCheckpointStoreOwnerLockSources).
	"internal/checkpoint/store.go:Reader.withStoreLock":     "nested checkpoint-artifacts store lock inside an owner workspace; mutations also prove the owner lock",
	"internal/androidorientation/store_linux.go:Store.lock": "Android orientation state file",
	"internal/androidruntime/startup_linux.go:Run":          "Android runtime startup lock file",
	// OPS-03 scheduled control-plane backup (control-plane-recovery
	// scheduled-backup, shapebox-cp, control-plane host): single-writer
	// lock on <backup root>/.lock after guardBackupRoot proves a 0700 root
	// owned by the job's user; the unit makes /var/lib/shapebox-node
	// inaccessible. Never a node owner workspace.
	"internal/cprecovery/schedule.go:lockRoot":       "scheduled backup root single-writer lock (own StateDirectory), not a workspace",
	"internal/d03teardown/platform_unix.go:lockFile": "d03 teardown tool state file",
	"internal/m3teardown/platform_unix.go:lockFile":  "M3 teardown tool state file",
	"internal/m3purge/plan_linux.go:Env.lock":        "M3 archived-secret purge tool run lock (its own state directory), not a workspace",
	"internal/m3purge/plan_linux.go:Env.checkHost":   "M3 purge: non-blocking shared probe of the teardown tool lock, released at once; writes nothing",
	"internal/m5purge/plan_linux.go:Env.lock":        "M5-H9 archived-secret purge tool run lock (its own state directory), not a workspace",
	"internal/m5purge/plan_linux.go:Env.checkHost":   "M5-H9 purge: non-blocking shared probe of the r4 teardown tool lock, released at once; writes nothing",
	"internal/devcompose/init.go:openVolume":         "development compose volume initialization",
	"internal/devcompose/renew.go:renewTLS":          "serializes localhost certificate replacement in the initialized development volume",

	"internal/nodeteardown/apply_linux.go:lockTeardownUnitDirectory": "serializes teardown with installer writes to the fixed shared systemd unit directory",

	"internal/nodeteardown/apply_linux.go:applier.lockConfiguration":                 "fixed installer configuration directory pinned for teardown and configuration archival",
	"internal/machines/preview_customer_operator_config_linux.go:openCustomerReview": "shared read lock on the regular review file during DNS verification or operator approval",
	"internal/nodeclient/trust_stage.go:lockTrustStageDirectory":                     "pinned CA configuration directory during trust staging, restricted to trustStageApply below",
	"internal/nodeclient/guest_exec.go:Client.ReconcileExec":                         "shared cycle lock on the pinned node agent state directory, outside host owner workspaces",

	// Engine.open holds the journal lock for every engine session (enter,
	// Sweep, pruneQuarantine). The engine runs only in the guest (guest-agent's
	// file stream bridge and the Android action backend, both on the VM's
	// /data); it never opens a host owner workspace.
	"internal/guestfilestream/engine_linux.go:Engine.open":  "guest file stream journal inside the VM",
	"internal/guestfilestreamidentity/lease_linux.go:serve": "file stream identity lease lock file",
	"internal/guestprotocol/file_linux.go:fileEngine.open":  "guest file journal inside the VM",
	"internal/labnetwork/server.go:newServer":               "lab network journal lock file",
	"internal/nodeclient/client.go:openClient":              "node agent state lock file",
	"internal/serviceinstall/platform_linux.go:lockData":    "service installation data directory",
	"internal/userclient/storage.go:openStorage":            "CLI user storage lock file",

	"internal/nodeteardown/retained_review_linux.go:withRetainedLock": "original and retained teardown checks hold installation DATA exclusively for read-only observation",
}

// These sites are classified for exactly one acquisition on the reviewed
// descriptor. Additional acquisitions or different modes need fresh review.
var singleLockCalls = map[string]string{
	"internal/serviceinstall/upgrade_owner_lease_linux.go:lockUpgradeServiceOwner":                                "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_genesis_ins01vm_linux.go:probeINS01VMData":                                   "unix.Flock(int(in.state.data.Fd()), unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_cycle_ins01vm_linux.go:ins01VMFirst.inspectCycle":                            "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_owner_ins01vm_linux.go:ins01VMFirst.compareOwner":                            "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_ins01_launch_generation_ins01vm_linux.go:ins01GenerationPin.read":            "unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_ins01_launch_rollback_worker_ins01vm_linux.go:ins01SettlementWorker.acquire": "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_ins01_recovery_owner_ins01vm_linux.go:ins01CrashWorker":                      "unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_reboot_owner_linux.go:rebootReview.withFiles":                                "unix.Flock(int(state.agent.Fd()), unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_verify_reboot_linux.go:rebootReadback.lockInstallation":                      "unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB)",
	"internal/hostruntime/fleet_handoff_linux.go:FleetHandoff.ClaimFleet":                                         "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_operator_pin.go:operatorPinStore.lock":                                       "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_inventory_pins.go:inventoryPins.lock":                                        "unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)",
	"internal/serviceinstall/upgrade_agent_lock_linux.go:pinUpgradeAgentLock":                                     "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)",
	"internal/nodeteardown/apply_linux.go:applier.lockConfiguration":                                              "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)",
	"internal/machines/preview_customer_operator_config_linux.go:openCustomerReview":                              "unix.Flock(int(config.file.Fd()), unix.LOCK_SH|unix.LOCK_NB)",
	"internal/nodeclient/trust_stage.go:lockTrustStageDirectory":                                                  "unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)",
	"internal/nodeclient/guest_exec.go:Client.ReconcileExec":                                                      "syscall.Flock(int(root.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)",
}

// persistentLockArgs are the only arguments a direct persistentLock caller may
// pass outside a function that applies the fence: fleet directories.
var persistentLockArgs = map[string]bool{"dir": true, "f.dir": true}

// classifiedLockPathArgs pins the path argument of classified lock wrappers
// that take one, so a classification cannot be reused for an owner workspace.
var classifiedLockPathArgs = map[string]map[string]bool{
	"checkpointProbePoolLock": {`"/run/shapebox-helper-network.lock"`: true},
}

// lockPrimitiveNames are lock calls that must never escape as values.
var lockPrimitiveNames = map[string]bool{"Flock": true, "FcntlFlock": true}

type lockSource struct {
	path string
	raw  []byte
}

func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	t := fn.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if index, ok := t.(*ast.IndexExpr); ok {
		t = index.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// lockAcquisition reports whether call takes an advisory or record lock:
// flock(2) through any package, fcntl locking helpers, or a raw flock/fcntl
// system call. Releases (LOCK_UN, F_UNLCK) are not acquisitions.
func lockAcquisition(call *ast.CallExpr, text func(ast.Node) string) bool {
	name := ""
	switch f := call.Fun.(type) {
	case *ast.Ident:
		name = f.Name
	case *ast.SelectorExpr:
		name = f.Sel.Name
	}
	args := ""
	for _, a := range call.Args {
		args += text(a) + ","
	}
	if strings.Contains(args, "LOCK_UN") || strings.Contains(args, "F_UNLCK") {
		return false
	}
	switch {
	case name == "Flock" || name == "FcntlFlock":
		return true
	case strings.HasPrefix(name, "Syscall") || strings.HasPrefix(name, "RawSyscall"):
		return strings.Contains(args, "SYS_FLOCK") || strings.Contains(args, "SYS_FCNTL")
	case name == "FcntlInt":
		return strings.Contains(args, "SETLK") || strings.Contains(args, "OFD_")
	}
	return false
}

// scanOwnerLocks returns every lock acquisition that can open an owner
// workspace without the reboot recovery fence.
func scanOwnerLocks(t *testing.T, sources []lockSource) (violations []string, sites map[string]bool) {
	t.Helper()
	sites = map[string]bool{}
	for _, src := range sources {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, src.path, src.raw, 0)
		if err != nil {
			t.Fatal(err)
		}
		text := func(n ast.Node) string {
			return string(src.raw[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
		}
		// Lock acquisitions outside any function body (package-level function
		// literals) have no owner to classify.
		inFunc := map[ast.Node]bool{}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			inFunc[fn] = true
			key := src.path + ":" + funcName(fn)
			var firstLock, lastLock, lastFence token.Pos
			called := map[*ast.Ident]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if lockAcquisition(call, text) {
					if want, ok := singleLockCalls[key]; ok && (firstLock != token.NoPos || text(call) != want) {
						violations = append(violations, fset.Position(call.Pos()).String()+": "+key+" changed its classified lock acquisition")
					}
					if firstLock == token.NoPos || call.Pos() < firstLock {
						firstLock = call.Pos()
					}
					if call.Pos() > lastLock {
						lastLock = call.Pos()
					}
				}
				switch f := call.Fun.(type) {
				case *ast.Ident:
					called[f] = true
				case *ast.SelectorExpr:
					called[f.Sel] = true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok {
					return true
				}
				if allowed, ok := classifiedLockPathArgs[id.Name]; ok && (len(call.Args) != 1 || !allowed[text(call.Args[0])]) {
					violations = append(violations, fset.Position(call.Pos()).String()+": "+funcName(fn)+" calls the classified lock "+text(call)+" with an unclassified path")
				}
				switch id.Name {
				case "lockTrustStageDirectory":
					if key != "internal/nodeclient/trust_stage.go:trustStageApply" || len(call.Args) != 1 || text(call.Args[0]) != "d.ca" {
						violations = append(violations, fset.Position(call.Pos()).String()+": "+key+" uses the trust staging lock outside the pinned CA directory")
					}
				case "recoveryAdmissionFence":
					if call.Pos() > lastFence {
						lastFence = call.Pos()
					}
				case "persistentLockAt":
					// The pinned-workspace primitive: only its fenced wrapper.
					if fn.Recv != nil || fn.Name.Name != "persistentProfileLockAt" {
						violations = append(violations, fset.Position(call.Pos()).String()+": "+funcName(fn)+" locks "+text(call)+" without the reboot recovery fence; use persistentProfileLockAt")
					}
				case "persistentLock":
					wrapper := fn.Recv == nil && fn.Name.Name == "persistentProfileLock"
					if !wrapper && (len(call.Args) != 1 || !persistentLockArgs[text(call.Args[0])]) {
						violations = append(violations, fset.Position(call.Pos()).String()+": "+funcName(fn)+" locks "+text(call)+" without the reboot recovery fence; use persistentProfileLock")
					}
				}
				return true
			})
			// persistentLock or a lock primitive used as a value (alias, callback,
			// field) escapes the call-site checks above.
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && (id.Name == "persistentLock" || id.Name == "persistentLockAt" || id.Name == "lockTrustStageDirectory" || lockPrimitiveNames[id.Name]) && !called[id] {
					violations = append(violations, fset.Position(id.Pos()).String()+": "+funcName(fn)+" uses "+id.Name+" as a value")
				}
				return true
			})
			if firstLock == token.NoPos {
				continue
			}
			sites[key] = true
			if lastFence > lastLock {
				continue // the function itself refuses a fenced root after its last lock
			}
			if _, ok := nonOwnerLockSites[key]; !ok {
				violations = append(violations, fset.Position(firstLock).String()+": "+key+" acquires a lock without applying recoveryAdmissionFence after it and is not classified in nonOwnerLockSites")
			}
		}
		for _, decl := range file.Decls {
			if inFunc[decl] {
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && lockAcquisition(call, text) {
					violations = append(violations, fset.Position(call.Pos()).String()+": package-level lock acquisition")
				}
				if id, ok := n.(*ast.Ident); ok && (id.Name == "persistentLock" || id.Name == "lockTrustStageDirectory") {
					if _, isFunc := decl.(*ast.FuncDecl); !isFunc {
						violations = append(violations, fset.Position(id.Pos()).String()+": package-level reference to "+id.Name)
					}
				}
				return true
			})
		}
	}
	sort.Strings(violations)
	return violations, sites
}

// moduleLockSources reads every non-test Go file in the module that could
// name a lock primitive.
func moduleLockSources(t *testing.T) []lockSource {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal("module root not found", err)
	}
	var out []lockSource
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		s := string(raw)
		if !strings.Contains(s, "Flock") && !strings.Contains(s, "SYS_F") && !strings.Contains(s, "FcntlInt") && !strings.Contains(s, "persistentLock") && !strings.Contains(s, "lockTrustStageDirectory") &&
			!strings.Contains(s, "RebootFleet") && !strings.Contains(s, "rebootFleetReady") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		out = append(out, lockSource{path: filepath.ToSlash(rel), raw: raw})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestOwnerLocksApplyRebootRecoveryFence keeps every lock acquisition in the
// module on the fenced path. A retained reboot-recovery registry entry must
// refuse each ordinary owner writer, including writers added after the fence
// was introduced (checkpoint transitions, ordinary resume recovery, disposal
// and cleanup, retained peers) and any new lock primitive, whatever its name.
func TestOwnerLocksApplyRebootRecoveryFence(t *testing.T) {
	violations, sites := scanOwnerLocks(t, moduleLockSources(t))
	for _, v := range violations {
		t.Error(v)
	}
	for key := range nonOwnerLockSites {
		if !sites[key] {
			t.Errorf("stale nonOwnerLockSites entry %s: no lock acquisition found", key)
		}
	}
	if len(sites) < 10 {
		t.Fatalf("found only %d lock sites; scanner is stale", len(sites))
	}
}

// Keep Apply itself subject to the fence even though its unit helper is classified.
func TestOwnerLockGuardRejectsUnfencedTeardownApply(t *testing.T) {
	const path = "internal/nodeteardown/apply_linux.go"
	src := lockSource{path: path, raw: []byte(`package nodeteardown
func Apply(workspace int) error { return unix.Flock(workspace, unix.LOCK_EX) }
`)}
	violations, _ := scanOwnerLocks(t, []lockSource{src})
	if len(violations) != 1 || !strings.Contains(violations[0], path+":Apply acquires a lock") {
		t.Fatalf("expected unfenced Apply lock violation, got %v", violations)
	}
}

// Inventory readers inspect a borrowed DATA lock. A new acquisition in
// any of the former exceptions must trigger owner review again.
func TestOwnerLockGuardRejectsInventoryAcquisition(t *testing.T) {
	for _, site := range []struct{ file, receiver, method string }{
		{"inventory_installation_linux.go", "planner", "installationLockMatches"},
		{"inventory_output_linux.go", "inventoryOutputParent", "dataLocked"},
		{"inventory_root_linux.go", "planner", "pinInventoryRoot"},
	} {
		path := "internal/nodeteardown/" + site.file
		raw := "package nodeteardown\nfunc (*" + site.receiver + ") " + site.method + "(fd int) error { return unix.Flock(fd, unix.LOCK_EX) }"
		violations, _ := scanOwnerLocks(t, []lockSource{{path: path, raw: []byte(raw)}})
		if len(violations) != 1 || !strings.Contains(violations[0], path+":"+site.receiver+"."+site.method+" acquires a lock") {
			t.Errorf("expected unclassified lock at %s, got %v", path, violations)
		}
	}
}

func TestOwnerLockGuardPinsClassifiedCalls(t *testing.T) {
	for _, site := range []struct{ path, fn, call string }{
		{"internal/serviceinstall/upgrade_operator_pin.go", "(operatorPinStore) lock", "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_inventory_pins.go", "(inventoryPins) lock", "unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_agent_lock_linux.go", "pinUpgradeAgentLock", "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_owner_lease_linux.go", "lockUpgradeServiceOwner", "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_genesis_ins01vm_linux.go", "probeINS01VMData", "unix.Flock(int(in.state.data.Fd()), unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_cycle_ins01vm_linux.go", "(ins01VMFirst) inspectCycle", "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_owner_ins01vm_linux.go", "(ins01VMFirst) compareOwner", "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_ins01_launch_generation_ins01vm_linux.go", "(ins01GenerationPin) read", "unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_ins01_launch_rollback_worker_ins01vm_linux.go", "(*ins01SettlementWorker) acquire", "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_ins01_recovery_owner_ins01vm_linux.go", "ins01CrashWorker", "unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_reboot_owner_linux.go", "(*rebootReview) withFiles", "unix.Flock(int(state.agent.Fd()), unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/serviceinstall/upgrade_verify_reboot_linux.go", "(*rebootReadback) lockInstallation", "unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/nodeteardown/apply_linux.go", "(*applier) lockConfiguration", "unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)"},
		{"internal/machines/preview_customer_operator_config_linux.go", "openCustomerReview", "unix.Flock(int(config.file.Fd()), unix.LOCK_SH|unix.LOCK_NB)"},
		{"internal/nodeclient/trust_stage.go", "lockTrustStageDirectory", "unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)"},
	} {
		for _, body := range []string{
			site.call + "; " + site.call,
			strings.Replace(site.call, "|unix.LOCK_NB", "", 1),
			"unix.Flock(workspace, unix.LOCK_EX|unix.LOCK_NB)",
		} {
			src := lockSource{path: site.path, raw: []byte("package fixture\nfunc " + site.fn + "() { " + body + " }")}
			if violations, _ := scanOwnerLocks(t, []lockSource{src}); len(violations) == 0 {
				t.Errorf("unreviewed call in %s: %s", site.fn, body)
			}
		}
	}
}

func TestOwnerLockGuardRestrictsExecCycle(t *testing.T) {
	const path = "internal/nodeclient/guest_exec.go"
	const shared = "syscall.Flock(int(root.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)"
	for _, body := range []string{
		shared + "; " + shared,
		"syscall.Flock(int(root.Fd()), syscall.LOCK_SH)",
		"syscall.Flock(int(root.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)",
		"syscall.Flock(int(workspace.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)",
	} {
		src := lockSource{path: path, raw: []byte("package nodeclient\nfunc (*Client) ReconcileExec() { " + body + " }")}
		violations, _ := scanOwnerLocks(t, []lockSource{src})
		if len(violations) != 1 || !strings.Contains(violations[0], path+":Client.ReconcileExec changed its classified lock acquisition") {
			t.Errorf("unexpected classification for %s: %v", body, violations)
		}
	}
}

func TestOwnerLockGuardRestrictsTrustStageLock(t *testing.T) {
	for _, body := range []string{
		"func trustStageApply() { lockTrustStageDirectory(d.state) }",
		"func other() { lockTrustStageDirectory(d.ca) }",
		"func other() { f := lockTrustStageDirectory; f(workspace) }",
		"var alias = lockTrustStageDirectory",
	} {
		src := lockSource{path: "internal/nodeclient/trust_stage.go", raw: []byte("package nodeclient\n" + body)}
		if violations, _ := scanOwnerLocks(t, []lockSource{src}); len(violations) == 0 {
			t.Errorf("trust staging lock escaped: %s", body)
		}
	}
}

// TestOwnerLockGuardRejectsUnfencedPrimitives adds deliberately unfenced lock
// primitives to the real module sources and requires the guard to name each.
func TestOwnerLockGuardRejectsUnfencedPrimitives(t *testing.T) {
	base := moduleLockSources(t)
	if v, _ := scanOwnerLocks(t, base); len(v) != 0 {
		t.Fatalf("baseline not clean: %v", v)
	}
	fixtures := map[string]string{
		"new flock primitive": `func lockOwnerWorkspace(p Profile) (*os.File, error) {
	fd, e := unix.Open(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(fd, unix.LOCK_EX); e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), p.Workspace), nil
}`,
		"fcntl record lock": `func (m *PersistentManager) recordLock() error {
	fd, _ := unix.Open(m.p.Workspace, unix.O_RDONLY, 0)
	return unix.FcntlFlock(uintptr(fd), unix.F_OFD_SETLK, &unix.Flock_t{Type: unix.F_WRLCK})
}`,
		"raw flock syscall": `func rawLock(fd int) error {
	_, _, e := unix.Syscall(unix.SYS_FLOCK, uintptr(fd), unix.LOCK_EX, 0)
	return e
}`,
		"fence before lock": `func earlyFence(p Profile) error {
	if e := recoveryAdmissionFence(p); e != nil {
		return e
	}
	fd, _ := unix.Open(p.Workspace, unix.O_RDONLY, 0)
	return unix.Flock(fd, unix.LOCK_EX)
}`,
		"workspace through persistentLock": `func (m *PersistentManager) directLock() (*os.File, error) {
	return persistentLock(m.p.Workspace)
}`,
		"pinned workspace through persistentLockAt": `func (m *PersistentManager) pinnedLock(ws *os.File) (*os.File, error) {
	return persistentLockAt(ws)
}`,
		"aliased persistentLock": `func aliasLock(p Profile) (*os.File, error) {
	var lock func(string) (*os.File, error)
	lock = persistentLock
	return lock(p.Workspace)
}`,
		"persistentLock as callback": `func callbackLock(p Profile, with func(func(string) (*os.File, error)) error) error {
	return with(persistentLock)
}`,
		"package-level lock": `var initLock = func(fd int) error { return unix.Flock(fd, unix.LOCK_EX) }`,
		"second lock after the fence": `func twoLocks(p Profile, other int) error {
	fd, _ := unix.Open(p.Workspace, unix.O_RDONLY, 0)
	if e := unix.Flock(fd, unix.LOCK_EX); e != nil {
		return e
	}
	if e := recoveryAdmissionFence(p); e != nil {
		return e
	}
	return unix.Flock(other, unix.LOCK_EX)
}`,
		"flock as a value": `func valueLock(p Profile) error {
	lock := unix.Flock
	fd, _ := unix.Open(p.Workspace, unix.O_RDONLY, 0)
	return lock(fd, unix.LOCK_EX)
}`,
		"probe pool lock on a workspace": `func probeWorkspace(p Profile) (*os.File, error) {
	return checkpointProbePoolLock(p.Workspace)
}`,
	}
	for name, body := range fixtures {
		t.Run(name, func(t *testing.T) {
			src := lockSource{path: "internal/hostruntime/zz_unfenced_fixture.go", raw: []byte("package hostruntime\n\n" + body + "\n")}
			violations, _ := scanOwnerLocks(t, append(append([]lockSource{}, base...), src))
			found := false
			for _, v := range violations {
				if strings.Contains(v, "zz_unfenced_fixture.go") {
					found = true
				}
			}
			if !found {
				t.Fatalf("guard missed %s: %v", name, violations)
			}
		})
	}
	// A fenced primitive is accepted, so the guard does not merely reject
	// every new lock.
	fenced := lockSource{path: "internal/hostruntime/zz_fenced_fixture.go", raw: []byte(`package hostruntime

func fencedOwnerLock(p Profile) (*os.File, error) {
	fd, e := unix.Open(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(fd, unix.LOCK_EX); e != nil {
		return nil, e
	}
	if e = recoveryAdmissionFence(p); e != nil {
		return nil, e
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	return os.NewFile(uintptr(fd), p.Workspace), nil
}
`)}
	if v, _ := scanOwnerLocks(t, append(append([]lockSource{}, base...), fenced)); len(v) != 0 {
		t.Fatalf("fenced primitive rejected: %v", v)
	}
}
