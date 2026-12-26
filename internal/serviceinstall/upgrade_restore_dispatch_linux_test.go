package serviceinstall

import (
	"context"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type dispatchTestListener struct {
	accept func(context.Context) (modernPeer, int, error)
	closed bool
}

func (l *dispatchTestListener) Accept(ctx context.Context) (modernPeer, int, error) {
	return l.accept(ctx)
}
func (l *dispatchTestListener) Close() error { l.closed = true; return nil }

type dispatchTestPeer struct {
	authorize func(context.Context, int, string) error
	release   func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error
	closed    bool
}

func (p *dispatchTestPeer) Authorize(ctx context.Context, pid int, id string) error {
	return p.authorize(ctx, pid, id)
}
func (p *dispatchTestPeer) Release(ctx context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
	return p.release(ctx, c)
}
func (p *dispatchTestPeer) Close() error { p.closed = true; return nil }

// Run the active writer, observer and durable receipt append together. A lost
// reply at any boundary must not start another node or retire an uncertain hold.
func TestModernRestartDispatch(t *testing.T) {
	phases := []string{"prepare", "listen", "publish", "unlock", "start", "accept", "authorize", "confirm", "release", "operator", "retain", "load", "retire"}
	// The witness and the writer capture the stopped baseline independently.
	// Keep the journal and observed process unchanged across these tests.
	stopBefore := map[string]string{
		"same_tick":            "",
		"early_invocation":     "authorize",
		"late_invocation":      "authorize",
		"dispatch_clock_error": "start",
		"dispatch_regression":  "start",
		"behind_witness":       "start",
		"dispatch_expired":     "start",
		"return_clock_error":   "accept",
		"return_regression":    "accept",
		"return_expired":       "accept",
	}
	faults := []string{"missing_hierarchy", "hierarchy_before", "hierarchy_after", "archive_ack", "archive_pin", "swap", "helper", "prepare", "observer_registration", "observer_identity_rename", "listen", "publish", "selector", "stopped", "missing_continuity", "registration_drift", "selector_drift", "selector_during_check", "late_cgroup", "late_helper", "late_lock", "continuity_cancel", "unlock", "start", "accept", "peer_pid", "identity", "authorize", "observer_marker_before", "observer_ack_tmp", "observer_revoked", "observer_process_before", "observer_invocation_before", "observer_generation_before", "observer_marker_after", "observer_replaced_state", "observer_process_after", "observer_generation_after", "confirm", "confirmation", "posted_identity", "release", "operator", "retain", "load", "retire", "canceled", "late_selector", "exhausted_sequence"}
	guardStop := map[string]string{
		"guard_listen":  "publish",
		"guard_publish": "unlock",
		"guard_pre":     "start",
		"guard_start":   "accept",
		"guard_accept":  "authorize",
		"guard_post":    "release",
		"guard_load":    "retire",
	}
	faults = append(faults, slices.Sorted(maps.Keys(guardStop))...)
	faults = append(faults, slices.Sorted(maps.Keys(stopBefore))...)
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				f.e.CertificateExpires = time.Now().UTC().Truncate(time.Second).Add(time.Hour)
			})
			n := 8
			if fault == "swap" {
				n = 6
			}
			f := newModernObserverFixture(t, c, n)
			reg := f.reg
			if fault == "exhausted_sequence" {
				reg.Sequence = math.MaxInt64
			}
			w := f.window
			now := w.from
			stop, windowCase := stopBefore[fault]
			var lowerRead, upperRead, jobReturned, observed bool
			var guardLost bool
			var events []string
			var confirmation upgradegrant.RollbackHeartbeatConfirmation
			var retained rollbackWitnessEvidence
			var stops, pre, post, loads int
			record := func(name string) error {
				t.Helper()
				if len(events) >= len(phases) || phases[len(events)] != name {
					t.Fatalf("unexpected %s after %v", name, events)
				}
				events = append(events, name)
				if fault == "guard_"+name {
					guardLost = true
				}
				if name == fault {
					return ErrRecoveryRequired
				}
				return nil
			}
			selector := &testRollbackSelector{reg: reg, intact: true, retire: func(receipt upgradegrant.RollbackReceipt) error {
				raw, err := os.ReadFile(filepath.Join(f.dir, "receipt.json"))
				if err != nil || retained.receipt != string(raw) || string(upgradeJSON(t, receipt)) != string(raw) || loads < 2 {
					t.Fatal("retirement before durable verified receipt", err, loads)
				}
				return record("retire")
			}}
			reader := nodeHealthReader{
				clock: func() (uint64, error) { return now, nil },
				read: func(step context.Context, cursor string) ([]byte, error) {
					if step.Err() != nil {
						t.Fatal("expired journal read")
					}
					if cursor == "" {
						return encodeHealthJournal(t, f.rows[:1]), nil
					}
					if cursor != w.cursor || now != w.until {
						t.Fatal("journal outside running window")
					}
					return encodeHealthJournal(t, f.rows), nil
				},
			}
			live := runningReportReview{
				observe: func(context.Context, Plan, string) (runningUpgradeUnits, error) {
					observed = true
					return f.units, nil
				},
				generation: func(_ context.Context, pid int) (hostruntime.GenerationObservation, error) {
					if pid != f.helper.process.pid {
						t.Fatal("wrong helper")
					}
					g := f.proof.Generation
					g.CgroupInode = f.units.cgroupInode
					return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
				},
			}
			observer := modernRestartObserver{state: f.state, source: f.source, registration: reg, reader: reader, live: live, helper: f.helper, evidence: f.evidence, records: f.records,
				liveGuard: func(context.Context) error {
					if guardLost || windowCase && (lowerRead && !jobReturned || jobReturned && !upperRead) {
						return ErrRecoveryRequired
					}
					return nil
				},
				operator: func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
					return confirmation, record("operator")
				},
				retain: func(_ context.Context, e rollbackWitnessEvidence) error {
					if e.confirmation != confirmation || !e.validObservation(reg.Node, reg.Binding.FromReceiptSHA256) {
						t.Fatal("retained unrelated evidence")
					}
					retained = e
					if fault == "late_selector" {
						selector.intact = false
					}
					return record("retain")
				},
			}
			if fault == "observer_registration" {
				observer.registration.Sequence++
			}
			// Only the independent reader sees drift. Each individual sample
			// remains stable across the generation read, including after confirm.
			drifted := false
			agentDir := f.state.agent.Name()
			writeAgent := func(name, content string) {
				t.Helper()
				path := filepath.Join(agentDir, name)
				journalOK(t, exclusive(path, []byte(content), 0600))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			if fault == "observer_identity_rename" {
				writeAgent(upgradeIdentityName, "before")
			}
			observer.live.observe = func(context.Context, Plan, string) (runningUpgradeUnits, error) {
				sample := f.units
				if fault == "observer_invocation_before" && confirmation.AcceptedAt.IsZero() {
					sample.node.invocation = "bb55bb55bb55bb55bb55bb55bb55bb55"
					drifted = true
				}
				if fault == "observer_process_before" || fault == "observer_process_after" && !confirmation.AcceptedAt.IsZero() {
					sample.nodeProcess.start++
					drifted = true
				}
				return sample, nil
			}
			observer.live.generation = func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
				g, err := live.generation(step, pid)
				before := confirmation.AcceptedAt.IsZero()
				if fault == "observer_generation_before" && before || fault == "observer_generation_after" && !before {
					g.Generation.WorkspaceInode++
					g.SHA256 = g.Generation.SHA256()
					drifted = true
				}
				return g, err
			}
			review := modernRestartReview{observer: observer,
				confirm: func(_ context.Context, id string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
					if id != w.invocation {
						t.Fatal("confirmation for different invocation")
					}
					confirmation = upgradegrant.RollbackHeartbeatConfirmation{Registration: reg, Invocation: id, AcceptedAt: time.Now().UTC()}
					if fault == "confirmation" {
						confirmation.Registration.Sequence++
					}
					switch fault {
					case "observer_marker_after":
						writeAgent(upgradeReportMarkerName, "pending")
						drifted = true
					case "observer_replaced_state":
						journalOK(t, os.Rename(agentDir, agentDir+".old"))
						journalOK(t, os.Mkdir(agentDir, 0700))
						journalOK(t, os.Chown(agentDir, int(UID), int(GID)))
						// Isolate the observer's retained directory check. The
						// writer would also reject the changed DATA timestamp.
						root, err := lockedUpgradeDataStamp(f.in.stage.data)
						journalOK(t, err)
						f.in.stage.root = root
						if !f.in.stage.intact() {
							t.Fatal("writer stage unexpectedly invalid")
						}
						drifted = true
					case "observer_identity_rename":
						writeAgent(upgradeIdentityName+".tmp", "after")
						identity := filepath.Join(agentDir, upgradeIdentityName)
						journalOK(t, os.Rename(identity+".tmp", identity))
					}
					return confirmation, record("confirm")
				},
				load: func(context.Context) (rollbackWitnessEvidence, error) {
					loads++
					if loads == 1 {
						return retained, record("load")
					}
					return retained, nil
				},
			}
			// Run successful dispatches through the durable store as well.
			// Simulate only the external digest custodian, with no view of
			// the receipt or journal. Each writer check must reload the file.
			if fault == "swap" || fault == "helper" || fault == "archive_ack" || fault == "archive_pin" {
				path := t.TempDir()
				journalOK(t, os.Chmod(path, 0700))
				dir, err := os.Open(path)
				journalOK(t, err)
				defer dir.Close()
				var pin string
				archive := rollbackWitnessArchive{dir: dir, node: reg.Node, plan: reg.Binding.PlanSHA256,
					publish: func(_ context.Context, digest string) error {
						if pin != "" {
							t.Fatal("duplicate witness publication")
						}
						pin = digest
						if fault == "archive_ack" {
							return ErrRecoveryRequired
						}
						return nil
					},
					current: func(context.Context) (string, error) {
						if fault == "archive_pin" && loads > 0 {
							return "", ErrRecoveryRequired
						}
						return pin, nil
					},
				}
				retain := review.observer.retain
				review.observer.retain = func(step context.Context, e rollbackWitnessEvidence) error {
					if err := retain(step, e); err != nil {
						return err
					}
					return archive.retain(step, e)
				}
				review.load = func(step context.Context) (rollbackWitnessEvidence, error) {
					loads++
					if loads == 1 {
						journalOK(t, record("load"))
					}
					return archive.load(step)
				}
			}
			peer := &dispatchTestPeer{
				authorize: func(_ context.Context, pid int, id string) error {
					if pid != w.pid || id != w.invocation || pre == 0 {
						t.Fatal("unverified peer or identity")
					}
					switch fault {
					case "observer_marker_before":
						writeAgent(upgradeReportMarkerName, "pending")
						drifted = true
					case "observer_ack_tmp":
						writeAgent(nodeHealthAckName+".tmp", "partial")
						drifted = true
					case "observer_revoked":
						writeAgent("revoked.json", "revoked")
						drifted = true
					}
					return record("authorize")
				},
				release: func(_ context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
					if c != confirmation || post == 0 {
						t.Fatal("release without independently verified post")
					}
					return record("release")
				},
			}
			listener := &dispatchTestListener{accept: func(context.Context) (modernPeer, int, error) {
				if windowCase {
					if !upperRead {
						t.Fatal("accepted a peer before sampling the job return")
					}
					// Even a late process looks current by the time Accept returns.
					now = w.until
				}
				if err := record("accept"); err != nil {
					return nil, 0, err
				}
				pid := w.pid
				if fault == "peer_pid" {
					pid++
				}
				return peer, pid, nil
			}}
			// Exercise the installed stopped callback at every dispatch
			// boundary. Drift after the continuity read must also block unlock.
			checks := 0
			locked := func(step context.Context) error {
				if fault == "late_lock" && checks == 3 {
					return ErrRecoveryRequired
				}
				return step.Err()
			}
			health := helperHealthReview{
				observe: func(step context.Context, digest string, p Plan) (stoppedUpgradeUnits, error) {
					if digest != f.helper.process.digest || p.Digest != f.proof.Installed.Digest || step.Err() != nil {
						t.Fatal("wrong restored observation")
					}
					current := f.helper
					if fault == "late_helper" && checks == 3 {
						current.process.start++
					}
					return current, nil
				},
				cgroup: func() (uint64, uint64, error) {
					ino := f.units.cgroupInode
					if fault == "late_cgroup" && checks == 3 {
						ino++
					}
					return f.units.cgroupDevice, ino, nil
				},
			}
			if fault != "missing_continuity" {
				health.stack.continuity = func(step context.Context, helper stoppedUpgradeUnits, dev, ino uint64) error {
					checks++
					if step.Err() != nil || checks != stops || helper != f.helper || dev != f.units.cgroupDevice || ino != f.units.cgroupInode {
						t.Fatal("wrong continuity pins")
					}
					if fault == "registration_drift" && checks == 2 || fault == "selector_drift" && checks == 3 {
						return ErrRecoveryRequired
					}
					if fault == "selector_during_check" && checks == 3 {
						selector.intact = false
					}
					if fault == "continuity_cancel" && checks == 3 {
						cancel()
					}
					return nil
				}
			}
			hierarchyReads := 0
			d := modernRestartDispatch{
				hierarchy: func(step context.Context, s stoppedUpgradeUnits, u *runningUpgradeUnits) error {
					hierarchyReads++
					if step.Err() != nil || s != f.helper || u == nil || slices.Contains(events, "release") {
						t.Fatal("unbound resource check")
					}
					if fault == "hierarchy_before" && hierarchyReads == 1 || fault == "hierarchy_after" && hierarchyReads == 4 {
						return ErrRecoveryRequired
					}
					return nil
				},
				source: f.source, agent: f.agent, helper: f.helper, reader: reader, live: live,
				protected: func(step context.Context) error {
					if windowCase && (lowerRead && !jobReturned || jobReturned && !upperRead) {
						t.Fatal("intervening check widened start window")
					}
					return step.Err()
				},
				identity: func(_ context.Context, posted bool) error {
					if posted {
						post++
						if fault == "guard_post" && post == 2 {
							guardLost = true
						}
						if confirmation.AcceptedAt.IsZero() {
							t.Fatal("posted identity check before confirmation")
						}
						if fault == "posted_identity" {
							return ErrRecoveryRequired
						}
					} else {
						pre++
						if fault == "guard_pre" && pre == 2 {
							guardLost = true
						}
						if fault == "identity" {
							return ErrRecoveryRequired
						}
					}
					return nil
				},
				stopped: func(step context.Context) error {
					stops++
					if fault == "stopped" {
						return ErrRecoveryRequired
					}
					return health.recheckStoppedRestore(step, f.proof, f.helper, f.units.cgroupDevice, f.units.cgroupInode, locked)
				},
				unlock: func(context.Context) error { return record("unlock") },
				start: func(context.Context) error {
					if stops != 3 || checks != 3 {
						t.Fatal("start without stopped recheck")
					}
					if windowCase {
						if !lowerRead || upperRead {
							t.Fatal("missing fresh clock before start")
						}
						jobReturned = true
					} else {
						now = w.until
					}
					if fault == "canceled" {
						cancel()
					}
					return record("start")
				},
				prepare: func(_ context.Context, r upgradegrant.RollbackHeartbeatRegistration) (modernRestartReview, error) {
					if r != reg || stops == 0 {
						t.Fatal("wrong or unverified registration")
					}
					return review, record("prepare")
				},
				listen: func(_ context.Context, r upgradegrant.RollbackHeartbeatRegistration) (modernListener, error) {
					if r != reg {
						t.Fatal("listener binding")
					}
					if err := record("listen"); err != nil {
						return nil, err
					}
					return listener, nil
				},
				publish: func(r upgradegrant.RollbackHeartbeatRegistration) (rollbackSelector, error) {
					if r != reg {
						t.Fatal("selector binding")
					}
					if err := record("publish"); err != nil {
						return nil, err
					}
					if fault == "selector" {
						selector.intact = false
					}
					return selector, nil
				},
			}
			if windowCase {
				// Let only the writer's baseline advance in the expiry cases.
				// Its own budget still has one tick left when the witness expires.
				d.reader.clock = func() (uint64, error) {
					switch {
					case pre < 2:
						if fault == "dispatch_expired" || fault == "return_expired" {
							now = w.from + 1
						}
						return now, nil
					case !jobReturned:
						lowerRead = true
						switch fault {
						case "dispatch_clock_error":
							return 0, ErrRecoveryRequired
						case "dispatch_regression":
							return w.from - 1, nil
						case "behind_witness":
							return w.from, nil
						case "dispatch_expired":
							return w.from + nodeHealthLimit, nil
						case "late_invocation":
							return w.started - 2, nil
						case "early_invocation":
							return w.started + 1, nil
						}
						return w.started, nil
					case !upperRead:
						upperRead = true
						switch fault {
						case "return_clock_error":
							return 0, ErrRecoveryRequired
						case "return_regression", "late_invocation":
							return w.started - 1, nil
						case "return_expired":
							return w.from + nodeHealthLimit, nil
						case "same_tick":
							return w.started, nil
						}
						return w.started + 2, nil
					default:
						return now, nil
					}
				}
				if fault == "behind_witness" {
					review.observer.reader.clock = func() (uint64, error) {
						if pre == 1 {
							return w.from + 1, nil
						}
						return now, nil
					}
				}
			}
			if fault == "missing_hierarchy" {
				d.hierarchy = nil
			}
			dispatch := func(step context.Context) error { return f.r.dispatchModern(step, f.in, f.proof, f.plan, reg, d) }
			err := dispatch(ctx)
			success := fault == "same_tick" || fault == "swap" || fault == "helper" || fault == "observer_identity_rename"
			if success {
				if err != nil || hierarchyReads != 4 || !slices.Equal(events, phases) {
					t.Fatal("incomplete dispatch", err, events)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("uncertain dispatch accepted", err)
			}
			if until, ok := guardStop[fault]; ok {
				if !guardLost || !slices.Equal(events, phases[:slices.Index(phases, until)]) ||
					slices.Contains(events, "publish") && !selector.Intact() {
					t.Fatal("supervision loss crossed dispatch boundary", events)
				}
				if _, err := os.Lstat(filepath.Join(f.dir, "receipt.json")); !os.IsNotExist(err) {
					t.Fatal("published receipt after supervision loss")
				}
			}
			if windowCase && !success {
				if observed != (stop == "authorize") || !lowerRead || upperRead != (stop != "start") || !slices.Equal(events, phases[:slices.Index(phases, stop)]) ||
					!selector.Intact() || selector.Registration() != reg || !confirmation.AcceptedAt.IsZero() {
					t.Fatal("invalid start window advanced or discarded selector", events)
				}
			}
			if slices.Contains(events, "listen") && fault != "listen" && !listener.closed || slices.Contains(events, "accept") && fault != "accept" && !peer.closed {
				t.Fatal("leaked channel")
			}
			if i := slices.Index(phases, fault); i >= 0 && len(events) != i+1 {
				t.Fatal("did not stop at injected failure", events)
			}
			switch fault {
			case "archive_ack", "archive_pin":
				expect := slices.Index(phases, "load")
				if fault == "archive_pin" {
					expect++
				}
				if _, err := os.Lstat(filepath.Join(f.dir, "receipt.json")); !os.IsNotExist(err) || !selector.Intact() || !slices.Equal(events, phases[:expect]) {
					t.Fatal("lost witness advanced publication", events, err)
				}
			case "missing_hierarchy":
				if len(events) != 0 {
					t.Fatal("started without hierarchy check", events)
				}
			case "hierarchy_before", "hierarchy_after":
				until := "authorize"
				if fault == "hierarchy_after" {
					until = "release"
				}
				if !slices.Equal(events, phases[:slices.Index(phases, until)]) || !selector.Intact() {
					t.Fatal("unexpected hierarchy refusal", events)
				}
			case "missing_continuity":
				if len(events) != 0 || checks != 0 || stops != 1 {
					t.Fatal("operator contacted without continuity", events)
				}
			case "registration_drift":
				if checks != 2 || !slices.Equal(events, phases[:2]) {
					t.Fatal("selector published after resource drift", events)
				}
			case "selector_drift", "selector_during_check", "late_cgroup", "late_helper", "late_lock", "continuity_cancel":
				if checks != 3 || !slices.Equal(events, phases[:3]) {
					t.Fatal("unlocked after resource drift", events)
				}
			case "observer_marker_before", "observer_ack_tmp", "observer_revoked", "observer_process_before", "observer_invocation_before", "observer_generation_before":
				if !drifted || !slices.Equal(events, phases[:slices.Index(phases, "confirm")]) {
					t.Fatal("expected observer refusal before confirmation", events)
				}
			case "observer_marker_after", "observer_replaced_state", "observer_process_after", "observer_generation_after":
				if !drifted || !slices.Equal(events, phases[:slices.Index(phases, "release")]) {
					t.Fatal("expected one confirmation and no release after observer drift", events)
				}
			}
			forbidden := map[string]string{"exhausted_sequence": "prepare", "stopped": "prepare", "observer_registration": "publish", "selector": "unlock", "canceled": "accept", "peer_pid": "authorize", "identity": "authorize", "posted_identity": "release", "confirmation": "release", "late_selector": "retire"}
			if bad := forbidden[fault]; bad != "" && slices.Contains(events, bad) {
				t.Fatal("unsafe progress", events)
			}
			count := len(events)
			if dispatch(t.Context()) != ErrRecoveryRequired || len(events) != count {
				t.Fatal("retried dispatch", events)
			}
		})
	}
}
