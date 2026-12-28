package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
	"golang.org/x/sys/unix"
)

const testForwardingControl = "/system.slice/" + networkUnitName

func makeForwardingGroup(t *testing.T, dir string) {
	t.Helper()
	path := dir + testForwardingControl
	journalOK(t, os.Mkdir(path, 0755))
	for file, value := range map[string]string{
		"cgroup.type": "domain\n", "cgroup.freeze": "0\n",
		"cgroup.events": "populated 0\nfrozen 0\n", "cgroup.procs": "", "cgroup.threads": "",
	} {
		journalOK(t, os.WriteFile(path+"/"+file, []byte(value), 0644))
	}
}

func replaceForwardingGroup(t *testing.T, dir string) {
	t.Helper()
	journalOK(t, os.Rename(dir+testForwardingControl, dir+"/previous"))
	makeForwardingGroup(t, dir)
}

// Drive the forward window with ordinary files. Only the simulated freezer
// writes controller state. No systemd unit or running helper is involved.
func TestUpgradeForwardObservations(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	const (
		prepared  = "intent"
		attempted = prepared + " freeze"
		inspected = attempted + " inventory"
		cleaned   = inspected + " owner thaw"
		drained   = cleaned + " drain"
		complete  = drained + " probe"
	)
	for _, tc := range []struct {
		name, steps string
		success     bool
	}{
		{"stable", complete, true},
		{"policy only", complete, true},
		{"policy drift", complete, false},
		{"policy invalid", complete, false},
		{"policy limit", prepared, false},
		{"unmanaged group", complete, true},
		{"forwarding present", complete, true},
		{"forwarding absent", complete, true},
		{"forwarding missing", "", false},
		{"forwarding unexpected", "", false},
		{"forwarding wrong path", "", false},
		{"forwarding busy", "", false},
		{"forwarding frozen", "", false},
		{"forwarding appeared", prepared, false},
		{"forwarding replaced", cleaned, false},
		{"forwarding thread", complete, false},
		{"authority before inventory", attempted + " owner thaw", false},
		{"authority before probe", drained, false},
		{"authority before host", complete, false},
		{"authority before stack", complete, false},
		{"stack missing", "", false},
		{"stack error", complete, false},
		{"stack invalid", complete, false},
		{"stack full", complete, false},
		{"stack inode", complete, false},
		{"stack cancel", complete, false},
		{"stack restart", complete, false},
		{"stack replacement", complete, false},
		{"stack limit", complete, false},
		{"absent node", complete, true},
		{"active node", "", false},
		{"node pid", "", false},
		{"node control mismatch", "", false},
		{"node transition at intent", prepared, false},
		{"helper transition during inventory", cleaned, false},
		{"node transition during probe", complete, false},
		{"unit limit", "", false},
		{"changed boot", "", false},
		{"helper restarted", "", false},
		{"already frozen", "", false},
		{"replace at intent", prepared, false},
		{"restart at intent", prepared, false},
		{"limit at intent", prepared, false},
		{"replace during freeze", attempted + " owner thaw", false},
		{"incomplete freeze", attempted + " owner thaw", false},
		{"inventory failure", cleaned, false},
		{"cancel inventory", cleaned, false},
		{"replace during inventory", cleaned, false},
		{"node active during inventory", cleaned, false},
		{"thaw during inventory", cleaned, false},
		{"incomplete thaw", cleaned, false},
		{"replace during thaw", cleaned, false},
		{"replace during drain", drained, false},
		{"restart during drain", drained, false},
		{"replace during probe", complete, false},
		{"restart during probe", complete, false},
		{"probe boot", complete, false},
		{"probe data", complete, false},
		{"probe ready", complete, false},
		{"probe blocked", complete, false}, {"probe reboot", complete, false},
		{"host machine", complete, false}, {"host device", complete, false}, {"host mount", complete, false}, {"host inode", complete, false}, {"host artifacts", complete, false}, {"host stale", complete, false}, {"host blocked", complete, false}, {"host certificate", complete, false}, {"host cancel", complete, false}, {"host replacement", complete, false},
		{"stale probe", complete, false},
		{"cancel probe", complete, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			g := &f.e.Generation
			dir := t.TempDir()
			root, err := os.Open(dir)
			journalOK(t, err)
			defer root.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			proc := upgradeHelperProcess{8501, 10, g.HelperSHA256, upgradeJournalStamp{Dev: 1, Ino: 100, Size: 3}}
			control := nodeMemoryCgroup
			if tc.name == "absent node" {
				control = ""
			}
			helper := dir + helperMemoryCgroup
			write := func(path, value string) { journalOK(t, os.WriteFile(path, []byte(value), 0644)) }
			for _, group := range g.ResourceEnvelope.Cgroups[1:] {
				if control == "" && group.Path == nodeMemoryCgroup {
					continue
				}
				path := dir + group.Path
				journalOK(t, os.Mkdir(path, 0755))
				write(path+"/memory.max", group.MemoryMax+"\n")
				write(path+"/memory.swap.max", group.MemorySwapMax+"\n")
				write(path+"/cgroup.type", "domain\n")
				write(path+"/cgroup.procs", "")
				write(path+"/cgroup.freeze", "0\n")
				if group.Path == "/system.slice" {
					write(path+"/cgroup.events", "populated 1\nfrozen 0\n")
				}
				if group.Path == nodeMemoryCgroup {
					write(path+"/cgroup.events", "populated 0\nfrozen 0\n")
				}
			}
			write(helper+"/supervisor/cgroup.procs", strconv.Itoa(proc.pid)+"\n")
			var st unix.Stat_t
			journalOK(t, unix.Stat(helper, &st))
			g.CgroupDevice, g.CgroupInode = uint64(st.Dev), st.Ino

			frozen := false
			setFrozen := func(on bool) {
				frozen = on
				value := "0"
				if on {
					value = "1"
				}
				write(helper+"/cgroup.freeze", value+"\n")
				for _, suffix := range []string{"", "/supervisor", "/smoke", "/persistent"} {
					populated := "0"
					if suffix == "" || suffix == "/supervisor" {
						populated = "1"
					}
					write(helper+suffix+"/cgroup.events", "populated "+populated+"\nfrozen "+value+"\n")
				}
			}
			setFrozen(tc.name == "already frozen")
			// Preserve the supervisor PID, every file and every limit. The directory
			// inode alone changes between observations, including across phases.
			replace := func() {
				path, old := helper+"/supervisor", dir+"/old"
				journalOK(t, os.Rename(path, old))
				journalOK(t, os.Mkdir(path, 0755))
				entries, err := os.ReadDir(old)
				journalOK(t, err)
				for _, entry := range entries {
					journalOK(t, os.Rename(old+"/"+entry.Name(), path+"/"+entry.Name()))
				}
			}
			state := "disabled"
			if f.e.Installed.Config.Installer.EnableService {
				state = "enabled"
			}
			units := stoppedUpgradeUnits{
				node:   upgradeUnitObservation{ServiceState: ServiceState{LoadState: "loaded", ActiveState: "inactive", SubState: "dead", FragmentPath: unitPath(nodeUnitName), UnitFileState: state}, control: control, changed: 101},
				helper: upgradeUnitObservation{ServiceState: ServiceState{LoadState: "loaded", ActiveState: "active", SubState: "running", FragmentPath: unitPath(helperUnitName), UnitFileState: state, MainPID: proc.pid}, control: helperMemoryCgroup, changed: 102},
				bootID: g.BootID, process: proc, meminfo: "MemTotal: 8388608 kB\n",
				nodeMemory: "MainPID=0\nControlGroup=" + control + "\nMemoryMax=268435456\nMemorySwapMax=0\n",
			}
			if strings.HasPrefix(tc.name, "forwarding ") {
				p := f.e.Installed
				p.Config.ManagedIPv4Forwarding = true
				p.Forwarding = &ForwardingPlan{Before: forwardingFixture()}
				f.e.Installed = SealPlan(p)
				_, _, state := expectedStoppedUnits(f.e.Installed)
				units.forwarding = upgradeUnitObservation{ServiceState: state, changed: 103}
				if tc.name != "forwarding absent" && tc.name != "forwarding appeared" {
					units.forwarding.control = testForwardingControl
					if tc.name != "forwarding missing" {
						makeForwardingGroup(t, dir)
					}
				}
			}
			switch tc.name {
			case "unmanaged group":
				makeForwardingGroup(t, dir)
				write(dir+testForwardingControl+"/cgroup.procs", "9999\n")
			case "forwarding unexpected":
				units.forwarding.control = ""
			case "forwarding wrong path":
				units.forwarding.control = nodeMemoryCgroup
			case "forwarding busy":
				write(dir+testForwardingControl+"/cgroup.procs", "9999\n")
			case "forwarding frozen":
				write(dir+testForwardingControl+"/cgroup.events", "populated 0\nfrozen 1\n")
			case "active node":
				units.node.ActiveState = "active"
			case "node control mismatch":
				units.node.control = ""
			case "node pid":
				units.node.MainPID = 9000
			case "unit limit":
				units.nodeMemory = strings.Replace(units.nodeMemory, "268435456", "max", 1)
			case "changed boot":
				units.bootID = hiBootB
			case "helper restarted":
				units.process.start++
			}
			var steps []string
			record := func(ctx context.Context, step string) {
				if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
					t.Fatalf("unbounded or canceled %s", step)
				}
				steps = append(steps, step)
			}
			w := upgradeFreezeWindow{
				freeze: func(ctx context.Context) error {
					record(ctx, "freeze")
					setFrozen(true)
					switch tc.name {
					case "replace during freeze":
						replace()
					case "incomplete freeze":
						write(helper+"/persistent/cgroup.events", "populated 0\nfrozen 0\n")
					}
					return nil
				},
				owner: func(ctx context.Context) error { record(ctx, "owner"); return nil },
				thaw: func(ctx context.Context) error {
					record(ctx, "thaw")
					setFrozen(false)
					switch tc.name {
					case "incomplete thaw":
						write(helper+"/supervisor/cgroup.events", "populated 1\nfrozen 1\n")
					case "replace during thaw":
						replace()
					}
					return nil
				},
			}
			var phases []string
			stackCalls := 0
			// Refuse only after the preceding observation has returned. An
			// earlier authority check cannot cover time spent in that call.
			var next string
			refused := false
			if strings.HasPrefix(tc.name, "authority before ") {
				w.control = &upgradeFreezerControl{barrier: func(ctx context.Context, forward bool) error {
					if !forward || ctx.Err() != nil {
						t.Fatal("expected current forward authority check")
					}
					if tc.name == "authority before "+next {
						refused = true
						return ErrRecoveryRequired
					}
					return nil
				}}
			}
			observe := func(ctx context.Context) (stoppedUpgradeUnits, error) {
				if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
					t.Fatal("unbounded or canceled observation")
				}
				phase := strings.Join(steps, " ")
				phases = append(phases, phase)
				switch phase {
				case attempted:
					next = "inventory"
				case drained:
					next = "probe"
				case complete:
					next = "stack"
					if stackCalls != 0 {
						next = "host"
					}
				default:
					next = ""
				}
				return units, nil
			}
			inventory := func(ctx context.Context, got string) error {
				record(ctx, "inventory")
				if !frozen || got != control {
					t.Fatal("inventory outside original frozen hierarchy")
				}
				switch tc.name {
				case "cancel inventory":
					cancel()
				case "inventory failure":
					return os.ErrPermission
				case "forwarding replaced":
					replaceForwardingGroup(t, dir)
				case "replace during inventory":
					replace()
				case "helper transition during inventory":
					units.helper.changed++
				case "node active during inventory":
					units.node.ActiveState = "active"
				case "thaw during inventory":
					setFrozen(false)
				}
				return nil
			}
			probe := func(ctx context.Context, pid int) (localhelper.ProbeResponse, error) {
				if frozen || pid != proc.pid || strings.Join(steps, " ") != drained {
					t.Fatal("probe requires original helper after thaw and drain")
				}
				record(ctx, "probe")
				reply := localhelper.ProbeResponse{Version: localhelper.ProtocolVersion, Scope: localhelper.ProbeScope, Snapshot: installer.Snapshot{Status: "PreflightPassed", ObservedAt: f.now, BootID: g.BootID, DataDir: f.e.Installed.Config.Installer.DataDir}}
				switch tc.name {
				case "replace during probe":
					replace()
				case "node transition during probe":
					units.node.changed++
				case "restart during probe":
					units.process.start++
				case "probe boot":
					reply.Snapshot.BootID = hiBootB
				case "probe data":
					reply.Snapshot.DataDir += "/other"
				case "probe blocked":
					reply.Snapshot.Status = "Blocked"
				case "probe reboot":
					reply.Snapshot.Status = "NeedsReboot"
				case "probe ready":
					reply.Ready = true
				case "stale probe":
					reply.Snapshot.ObservedAt = f.now.Add(-time.Nanosecond)
				case "cancel probe":
					cancel()
				}
				next = "host"
				return reply, nil
			}
			hostCalls := 0
			host := func(ctx context.Context, cfg installer.Config) (installer.Snapshot, error) {
				hostCalls++
				if frozen || ctx.Err() != nil || cfg.DataDir != f.e.Host.DataDir {
					t.Fatal("host check outside the post-thaw window")
				}
				h := f.e.Host
				switch tc.name {
				case "forwarding thread":
					write(dir+testForwardingControl+"/cgroup.threads", "9999\n")
				case "host machine":
					h.MachineIDHash = hash(nil)
				case "host device":
					h.DataDevice++
				case "host mount":
					h.MountID += "1"
				case "host inode":
					h.DataInode++
				case "host artifacts":
					h.Artifacts = nil
				case "host stale":
					h.ObservedAt = f.now.Add(-time.Nanosecond)
				case "host blocked":
					h.Status = "Blocked"
				case "host cancel":
					cancel()
				case "host replacement":
					replace()
				}
				return h, nil
			}
			if tc.name == "host certificate" {
				f.e.CertificateExpires = f.now.Add(29 * time.Minute)
			}
			controls := g.ResourceEnvelope
			policyOnly := strings.HasPrefix(tc.name, "policy ")
			if policyOnly {
				f.e.Installed.Config.ResourceEnvelope = false
				f.e.Installed = sealFixture(f.e.Installed)
				g.ResourceEnvelope = nil
			}
			generationCalls := 0
			generation := func(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
				generationCalls++
				if !policyOnly || frozen || pid != proc.pid || ctx.Err() != nil {
					t.Fatal("unexpected generation observation")
				}
				current := *g
				if tc.name == "policy drift" {
					current.CgroupInode++
				}
				return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Ready: tc.name == "policy invalid", Generation: current, SHA256: current.SHA256()}, nil
			}
			stack := func(ctx context.Context, pid int) (hostruntime.StoppedStackObservation, error) {
				stackCalls++
				if _, ok := ctx.Deadline(); !ok || policyOnly || frozen || pid != proc.pid || ctx.Err() != nil || strings.Join(steps, " ") != complete || hostCalls != 0 {
					t.Fatal("stack observation outside the original helper window")
				}
				got := hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: g.StoppedStackSHA256()}
				switch tc.name {
				case "stack error":
					return got, os.ErrPermission
				case "stack invalid":
					got.Scope = "generation_observation"
				case "stack full":
					got.SHA256 = g.SHA256()
				case "stack inode":
					changed := *g
					changed.CgroupInode++
					got.SHA256 = changed.StoppedStackSHA256()
				case "stack cancel":
					cancel()
				case "stack restart":
					units.process.start++
				case "stack replacement":
					replace()
				case "stack limit":
					write(dir+nodeMemoryCgroup+"/memory.max", "max\n")
				}
				return got, nil
			}
			if tc.name == "stack missing" || policyOnly {
				stack = nil
			}
			bound, err := bindForwardObservations(root, f.e, controls, generation, stack, proc, observe, inventory, probe, host, func() time.Time { return f.now }, w)
			if tc.name == "stack missing" {
				if err != ErrRecoveryRequired || len(steps) != 0 {
					t.Fatal("bound a resource envelope without a stopped stack reader")
				}
				return
			}
			journalOK(t, err)
			bound.intent = func(ctx context.Context) error {
				record(ctx, "intent")
				switch tc.name {
				case "forwarding appeared":
					makeForwardingGroup(t, dir)
				case "replace at intent":
					replace()
				case "node transition at intent":
					units.node.changed++
				case "restart at intent":
					units.process.start++
				case "limit at intent", "policy limit":
					write(dir+nodeMemoryCgroup+"/memory.max", "max\n")
				}
				return nil
			}
			bound.drained = func(ctx context.Context) error {
				record(ctx, "drain")
				if frozen {
					t.Fatal("drain before thaw")
				}
				switch tc.name {
				case "replace during drain":
					replace()
				case "restart during drain":
					units.process.start++
				}
				return nil
			}
			err = bound.runChecked(ctx, func() bool { return true })
			if strings.HasPrefix(tc.name, "authority before ") && (!refused || hostCalls != 0 || frozen) {
				t.Fatalf("refused=%t hostCalls=%d frozen=%t", refused, hostCalls, frozen)
			}
			if (tc.success || tc.name == "forwarding thread" || strings.HasPrefix(tc.name, "host ")) && hostCalls != 1 {
				t.Fatal("missing fresh host observation")
			}
			if strings.HasPrefix(tc.name, "stack ") && (stackCalls != 1 || hostCalls != 0) {
				t.Fatal("stack refusal did not stop before host observation")
			}
			if (tc.name == "authority before stack" || tc.name == "restart during probe" || tc.name == "replace during probe") && stackCalls != 0 {
				t.Fatal("read the stack after losing the original helper or authority")
			}
			if policyOnly && tc.name != "policy limit" && (generationCalls != 1 || g.ResourceEnvelope != nil) {
				t.Fatal("missing or contaminated policy-only observation")
			}
			var want error = ErrRecoveryRequired
			if tc.success {
				want = nil
				wantPhases := []string{"", prepared, attempted, inspected, cleaned, drained, complete}
				if !policyOnly {
					if stackCalls != 1 {
						t.Fatal("missing original helper stack observation")
					}
					wantPhases = append(wantPhases, complete, complete)
				}
				if got := strings.Join(phases, "|"); got != strings.Join(wantPhases, "|") {
					t.Fatalf("unexpected observation phases %q", got)
				}
			}
			if got := strings.Join(steps, " "); err != want || got != tc.steps {
				t.Fatalf("got %v and %q, want %v and %q", err, got, want, tc.steps)
			}
		})
	}
}
