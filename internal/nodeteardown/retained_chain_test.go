package nodeteardown

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func retainedFixture(t *testing.T, change func(*Plan, *Receipt)) (Host, []retainedPin, retainedObservation) {
	t.Helper()
	h, pins, o, _ := retainedDecisionFixture(t, change)
	return h, pins, o
}

func retainedDecisionFixture(t *testing.T, change func(*Plan, *Receipt)) (Host, []retainedPin, retainedObservation, [][]byte) {
	t.Helper()
	var decisions [][]byte
	digest := func(n int) string { return fmt.Sprintf("%064x", n) }
	h := Host{MachineIDHash: digest(1), Hostname: "example", DataDir: "/var/lib/lab", BootID: "11111111-1111-1111-1111-111111111111", FilesystemUUID: "22222222-2222-2222-2222-222222222222", DataDevice: 2, DataInode: 1, MountID: "9"}
	var pins []retainedPin
	o := retainedObservation{Targets: map[string]Identity{}}
	for i := 1; i <= 2; i++ {
		p := Plan{Version: PlanVersion, Kind: PlanKind, Scope: PlanScope, Applicable: true, Host: h,
			Install: Install{Shape: ShapeComplete, PlanDigest: digest(i + 10), InstallPlanFileSHA256: digest(i + 20), IntentSHA256: digest(i + 30), CompleteSHA256: digest(i + 40)},
			CP:      CP{Enrollment: EnrollmentEnrolled, NodeID: fmt.Sprintf("node-%d", i), Binding: BindingDecisionRecord, Verification: VerificationCPUnverified, Use: UseLabDrill}}
		raw, err := json.Marshal(Decision{
			Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: h.Hostname, MachineIDHash: h.MachineIDHash,
			InstallPlanDigest: p.Install.PlanDigest, Enrollment: EnrollmentEnrolled, NodeID: p.CP.NodeID,
			WorkloadTeardown: WorkloadTeardownCompleted, Reason: "fixture", DecidedBy: "operator", Reference: p.CP.NodeID,
		})
		if err != nil {
			t.Fatal(err)
		}
		p.CP.DecisionSHA256 = FileSHA256(raw)
		decisions = append(decisions, raw)
		p.Units = []Unit{{Name: serviceinstall.HelperUnitName, Planned: true, LoadState: "not-found"}, {Name: serviceinstall.NetworkUnitName, LoadState: "not-found"}, {Name: serviceinstall.NodeUnitName, Planned: true, LoadState: "not-found"}}
		p.Actions = append(p.Actions, Action{Step: 1, Kind: ActionVerifyStopped, Object: "cgroup:" + serviceinstall.HelperUnitName, Class: ClassPlan, Disposition: DispositionStop})
		roots := []string{"/etc", "/opt", "/var/lib", h.DataDir}
		for k, root := range roots {
			name := "service-file"
			if k == 3 {
				name = "service-install"
			}
			p.Actions = append(p.Actions, Action{Step: k + 2, Kind: ActionArchive, Class: ClassJournal, Object: root + "/" + name, Disposition: DispositionArchive, Identity: &Identity{Device: 2, Inode: uint64(20*i + k), Type: "directory"}})
			act := p.Actions[k+1]
			p.Objects = append(p.Objects, Object{Path: act.Object, Class: act.Class, State: "present", Disposition: act.Disposition, Identity: act.Identity})
		}
		p.Actions = append(p.Actions, Action{Step: 6, Kind: ActionDaemonReload, Object: "systemd", Disposition: DispositionNone})
		sort.Slice(p.Objects, func(i, j int) bool { return p.Objects[i].Path < p.Objects[j].Path })
		p.Digest = p.digest()
		b, err := Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		sha := FileSHA256(b)
		r := Receipt{Version: ReceiptVersion, Kind: ReceiptKind, Scope: PlanScope, Units: []string{serviceinstall.HelperUnitName, serviceinstall.NodeUnitName}, Forwarding: ForwardingNotPlanned, Steps: []StepOutcome{{1, ActionVerifyStopped, p.Actions[0].Object, "helper_cgroup_unpopulated"}}, PlanSHA256: sha, PlanDigest: p.Digest, Host: h, Install: p.Install, CP: p.CP}
		for k, root := range roots {
			a := Anchor{Root: root, Path: root + "/" + AnchorPrefix + sha, Device: 2, Inode: uint64(20*i + k + 10)}
			x := p.Actions[k+1]
			r.Anchors = append(r.Anchors, a)
			r.Steps = append(r.Steps, StepOutcome{x.Step, x.Kind, x.Object, "archived"})
			r.Archived = append(r.Archived, Archived{x.Step, x.Object, fmt.Sprintf("%s/%03d-%s", a.Path, x.Step, path.Base(x.Object)), x.Class, *x.Identity})
		}
		r.Steps = append(r.Steps, StepOutcome{6, ActionDaemonReload, "systemd", "units_not_found"})
		if i == 2 && change != nil {
			change(&p, &r)
			sort.Slice(p.Objects, func(i, j int) bool { return p.Objects[i].Path < p.Objects[j].Path })
			p.Digest = p.digest()
			b, err = Encode(p)
			if err != nil {
				t.Fatal(err)
			}
			r.PlanDigest = p.Digest
			old := sha
			sha = FileSHA256(b)
			r.PlanSHA256 = sha
			for k := range r.Anchors {
				r.Anchors[k].Path = strings.Replace(r.Anchors[k].Path, old, sha, 1)
			}
			for k := range r.Archived {
				r.Archived[k].To = strings.Replace(r.Archived[k].To, old, sha, 1)
			}
		}
		r.Digest = r.digest()
		raw, err = EncodeReceipt(r)
		if err != nil {
			t.Fatal(err)
		}
		o.Journals = append(o.Journals, retainedJournal{sha, b, raw})
		o.Anchors = append(o.Anchors, r.Anchors...)
		for _, a := range r.Archived {
			o.Targets[a.To] = a.Identity
		}
		pins = append(pins, retainedPin{sha, FileSHA256(raw)})
	}
	return h, pins, o, decisions
}

func TestRetainedChainProjection(t *testing.T) {
	h, pins, o, decisions := retainedDecisionFixture(t, nil)
	if !retainedChainMatches(h, pins, o) {
		t.Fatal("two completed projections with reusable original names")
	}
	for name, change := range map[string]func(*retainedObservation){
		"foreign name":     func(o *retainedObservation) { o.Anchors[0].Path = "/etc/.agents-cloud-recovery-old" },
		"duplicate anchor": func(o *retainedObservation) { o.Anchors[0] = o.Anchors[1] },
		"missing journal":  func(o *retainedObservation) { o.Journals = o.Journals[1:] },
		"changed receipt":  func(o *retainedObservation) { o.Journals[0].Receipt[0] = '!' },
		"interrupted":      func(o *retainedObservation) { o.Journals[1].Receipt = nil },
		"reordered":        func(o *retainedObservation) { o.Journals[0], o.Journals[1] = o.Journals[1], o.Journals[0] },
		"extra target":     func(o *retainedObservation) { o.Targets["/etc/extra"] = Identity{} },
		"missing target": func(o *retainedObservation) {
			for k := range o.Targets {
				delete(o.Targets, k)
				break
			}
		},
		"replaced target": func(o *retainedObservation) {
			for k, v := range o.Targets {
				v.Inode++
				o.Targets[k] = v
				break
			}
		},
		"oversize": func(o *retainedObservation) { o.Journals[0].Plan = make([]byte, MaxPlanBytes+1) },
	} {
		t.Run(name, func(t *testing.T) {
			h, pins, o := retainedFixture(t, nil)
			change(&o)
			if retainedChainMatches(h, pins, o) {
				t.Fatal("accepted divergent inventory")
			}
		})
	}
	for name, change := range map[string]func(*Plan, *Receipt){
		"repeated decision":   func(p *Plan, r *Receipt) { p.CP.DecisionSHA256 = FileSHA256(decisions[0]); r.CP = p.CP },
		"repeated install":    func(p *Plan, r *Receipt) { p.Install.PlanDigest = fmt.Sprintf("%064x", 11); r.Install = p.Install },
		"repeated enrollment": func(p *Plan, r *Receipt) { p.CP.NodeID = "node-1"; r.CP = p.CP },
		"reused inode":        func(_ *Plan, r *Receipt) { r.Anchors[0].Inode = 30 },
		"duplicate target":    func(_ *Plan, r *Receipt) { r.Archived[1] = r.Archived[0] },
		"wrong operation":     func(_ *Plan, r *Receipt) { r.Steps[0].Kind = ActionUnitStop },
		"missing reload":      func(p *Plan, r *Receipt) { p.Actions = p.Actions[:5]; r.Steps = r.Steps[:5] },
		"wrong reload target": func(p *Plan, r *Receipt) { p.Actions[5].Object = "other"; r.Steps[5].Object = "other" },
		"invented unit":       func(_ *Plan, r *Receipt) { r.Units = []string{"other.service"} },
		"missing unit": func(p *Plan, _ *Receipt) {
			p.Units = []Unit{{Name: serviceinstall.NodeUnitName, Planned: true, LoadState: "not-found"}}
		},
		"unplanned unit": func(p *Plan, r *Receipt) { p.Units[0].Name = "foreign.service"; r.Units[0] = p.Units[0].Name },
		"omitted stop": func(p *Plan, r *Receipt) {
			p.Units[0].LoadState = "loaded"
			p.Units[0].FragmentPath = serviceinstall.TeardownUnitDir + "/" + p.Units[0].Name
		},
		"invented rollback": func(_ *Plan, r *Receipt) { r.Forwarding = ForwardingRolledBack },
		"missing rollback": func(p *Plan, r *Receipt) {
			p.Units[1].Planned = true
			r.Units = []string{serviceinstall.HelperUnitName, serviceinstall.NetworkUnitName, serviceinstall.NodeUnitName}
			p.Objects = append(p.Objects, Object{Path: "forwarding:" + p.Host.DataDir + "/service-network", State: "present", Disposition: DispositionRollback})
		},
		"missing object":   func(p *Plan, _ *Receipt) { p.Objects = p.Objects[1:] },
		"changed identity": func(p *Plan, _ *Receipt) { p.Objects[0].Identity = p.Objects[1].Identity },
		"wrong cgroup":     func(p *Plan, r *Receipt) { p.Actions[0].Object = "other"; r.Steps[0].Object = "other" },
		"failed reload":    func(_ *Plan, r *Receipt) { r.Steps[5].Outcome = "failed" },
		"different host":   func(_ *Plan, r *Receipt) { r.Host.DataInode++ },
		"incomplete":       func(_ *Plan, r *Receipt) { r.Archived = r.Archived[:3] },
	} {
		t.Run(name, func(t *testing.T) {
			h, pins, o := retainedFixture(t, change)
			if retainedChainMatches(h, pins, o) {
				t.Fatal("accepted inconsistent re-pinned records")
			}
		})
	}
}
