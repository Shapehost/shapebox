package serviceinstall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Exercise the original directory locks and agent files. Only the fixture
// callbacks model service control, the baseline and live host observations.
func TestUpgradeStartWindow(t *testing.T) {
	for _, name := range []string{
		"verify_restart", "verify_late_restart", "verify_generation", "verify_probe_error", "verify_probe_deadline", "verify_probe_exchange",
		"prepare_restart", "prepare_late_restart", "prepare_generation", "prepare_probe_error", "prepare_probe_deadline", "prepare_probe_exchange",
		"certificate_missing", "prepare_missing", "prepare_error", "prepare_nil", "prepare_cancel", "prepare_deadline", "prepare_identity", "prepare_state", "prepare_authority",
		"cp_error", "cp_certificate", "cp_expiry", "cp_late", "cp_generation", "cp_plan", "cp_authorization", "cp_node",
		"release_missing", "release_error", "release_deadline", "release_cancel", "release_authority", "release_ack_exchange", "release_marker_exchange", "release_progress",
		"accept_error", "accept_pid", "grant_error", "grant_deadline", "grant_identity", "grant_state", "grant_drift", "stage_one_generation", "grant_generation", "grant_missing", "cp_mismatch", "post_grant_restart",
		"publication_missing", "publication_error", "publication_pid", "publication_ack", "publication_exchange", "publication_ctime", "publication_deadline",
		"verify_error", "verify_deadline", "verify_cancel", "verify_ack_exchange", "verify_authority", "verify_missing",
		"stable", "invalid_grant", "other_data", "lost_units", "lost_config", "lost_data", "authority",
		"late_authority", "deadline", "stopped_drift", "helper_drift", "start_error",
		"record_error", "missing_ack", "marker_exchange", "identity_exchange",
		"late_exchange", "canceled", "late_deadline",
		"stage_one_missing", "stage_one_restart", "stage_one_forwarding",
		"stopped_memory", "host_memory", "before_dispatch", "after_dispatch",
		"agent_lock_missing", "agent_lock_lost", "agent_lock_downgraded",
	} {
		t.Run(name, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "initial")
			f, j := c.f, c.j
			// Exercise the real durable writer on the successful path.
			var expected map[string]string
			var attempt string
			if name == "stable" {
				expected = upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
				attempt = j.data.Name() + "/service-upgrade/0001-" + hash([]byte(expected["plan.json"]))
				journalOK(t, os.MkdirAll(attempt, 0700))
				journalOK(t, exclusive(attempt+"/plan.json", []byte(expected["plan.json"]), 0600))
				for _, stage := range upgradegrant.CompletedStages() {
					if stage == "node_started" {
						break
					}
					file := stage + ".json"
					journalOK(t, exclusive(attempt+"/"+file, []byte(expected[file]), 0600))
				}
			}
			pin := func() *os.File {
				t.Helper()
				dir, err := os.Open(rootFixture(t))
				journalOK(t, err)
				t.Cleanup(func() { journalOK(t, dir.Close()) })
				return dir
			}
			units, config := pin(), pin()
			roots, err := lockUpgradeServiceRoots(j.data, units, config, units.Name(), config.Name())
			journalOK(t, err)
			defer roots.close()
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
				t.Fatal("authorization")
			}
			plan := upgradeJournalPlan{1, f.b, auth}
			proof := upgradeHistoricalProof{f.e, f.now}
			if name == "invalid_grant" {
				plan.Authorization.Signature = ""
			}
			if name == "other_data" {
				proof.Host.DataInode++
			}
			var g hostruntime.HostGeneration
			if !canonicalUpgradeRecord(string(upgradeJSON(t, proof.Generation)), &g) {
				t.Fatal("generation")
			}
			g.CgroupInode++
			g.HelperSHA256 = f.a.Artifacts.Helper
			*g.Artifacts = f.a.Artifacts
			g.ResourceEnvelope.NodeExecutableSHA256 = g.HelperSHA256
			window, rows := healthJournalFixture()
			for _, row := range rows {
				row["_BOOT_ID"] = strings.ReplaceAll(g.BootID, "-", "")
			}
			target := upgradeJournalStamp{Dev: 1, Ino: 3, Size: f.b.TargetAgentSize}
			proc := upgradeHelperProcess{pid: 42, start: 9, executable: target, digest: g.HelperSHA256}
			node, helper, forwarding := expectedStoppedUnits(proof.Installed)
			helper.MainPID = proc.pid
			before := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, changed: 100},
				helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, changed: 110},
				process: proc, bootID: g.BootID,
				meminfo: fmt.Sprintf("MemTotal: %d kB\n", proof.Host.MemoryTotalBytes/1024),
			}
			if proof.Installed.Forwarding != nil {
				before.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: 90}
			}
			verified := before
			verified.meminfo += "MemFree: 42 kB"
			switch name {
			case "stage_one_missing":
				verified = stoppedUpgradeUnits{}
			case "stage_one_restart":
				// Every later sample agrees on the replacement process.
				verified.process.start--
			case "stage_one_forwarding":
				verified.forwarding.changed++
			}
			node.ActiveState, node.SubState, node.MainPID = "active", "running", window.pid
			after := runningUpgradeUnits{
				node:   upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, invocation: window.invocation, started: window.started, changed: window.started + 1},
				helper: before.helper, forwarding: before.forwarding, process: proc, nodeProcess: proc,
				bootID: g.BootID, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode,
			}
			after.nodeProcess.pid = window.pid
			if name == "helper_drift" {
				// Both running samples agree, but this is no longer the original helper.
				after.process.start++
			}
			pending := upgradegrant.Pending{Plan: hash(upgradeJSON(t, plan)), Authorization: plan.Binding.AuthorizationSHA256}
			write := func(path string, raw []byte, mode os.FileMode) {
				t.Helper()
				journalOK(t, exclusive(path, raw, mode))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			exchange := func(path string, raw []byte, mode os.FileMode) {
				t.Helper()
				write(path+".new", raw, mode)
				journalOK(t, os.Rename(path+".new", path))
			}
			state := j.data.Name() + "/service-agent/"
			identity := state + "identity.json"
			marker := upgradeJSON(t, pending)
			write(j.pending, marker, 0400)
			write(state+"lock", nil, 0600)
			write(identity, []byte("identity"), 0600)
			stateDir, err := os.Open(state)
			journalOK(t, err)
			defer stateDir.Close()
			lock, err := pinUpgradeAgentLock(stateDir)
			journalOK(t, err)
			defer func() {
				if lock.held != nil {
					journalOK(t, lock.close())
				}
			}()
			// A separate open file description must be excluded until dispatch.
			other, err := os.OpenFile(state+"lock", os.O_RDWR, 0)
			journalOK(t, err)
			defer other.Close()
			excluded := func() {
				t.Helper()
				if err := unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
					t.Fatal("stopped agent lock was not exclusive", err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := window.from
			stops, captures, starts, records, waits, observations := 0, 0, 0, 0, 0, 0
			verifications, received, releases := 0, 0, 0
			accepted, prepares, grants, samples := 0, 0, 0, 0
			cert := [32]byte{1}
			var publication upgradegrant.Publication
			reader := nodeHealthReader{
				clock: func() (uint64, error) { return now, nil },
				read: func(_ context.Context, cursor string) ([]byte, error) {
					if cursor == "" {
						return encodeHealthJournal(t, rows[:1]), nil
					}
					if cursor != window.cursor || observations != 1 {
						t.Fatal("journal review out of order")
					}
					return encodeHealthJournal(t, rows), nil
				},
			}
			verifiedGeneration := g.SHA256()
			if name == "stage_one_generation" {
				verifiedGeneration = hash([]byte("other generation"))
			}
			w := upgradeStartWindow{
				agentLock:          lock,
				verifiedGeneration: verifiedGeneration,
				verified:           verified, reader: reader, certificate: cert,
				accept: func(step context.Context) (int, error) {
					accepted++
					if _, ok := step.Deadline(); !ok || records != 1 || accepted != 1 {
						t.Fatal("unbound accept")
					}
					switch name {
					case "accept_error":
						return 0, ErrRecoveryRequired
					case "accept_pid":
						return window.pid + 1, nil
					case "grant_identity":
						exchange(identity, []byte("identity"), 0600)
					case "grant_state":
						write(state+"unexpected", nil, 0600)
					}
					return window.pid, nil
				},
				grant: func(step context.Context, pid int, ack upgradegrant.HeartbeatAck) error {
					grants++
					if _, ok := step.Deadline(); !ok || prepares != 1 || grants != 1 || samples != 4 || pid != window.pid || ack != (upgradegrant.HeartbeatAck{Version: 1, Node: proof.NodeID, Invocation: window.invocation, Sequence: 17, Generation: g.SHA256(), Pending: pending}) {
						t.Fatal("wrong grant")
					}
					switch name {
					case "grant_error":
						return ErrRecoveryRequired
					case "grant_deadline":
						now = window.from + nodeHealthLimit
					case "post_grant_restart":
						after.nodeProcess.start++
					}
					return nil
				},
				exclusive: func(context.Context) error {
					if name == "prepare_authority" && prepares != 0 || name == "release_authority" && releases != 0 || name == "verify_authority" && verifications != 0 || name == "authority" || name == "late_authority" && observations == 2 {
						return ErrRecoveryRequired
					}
					return nil
				},
				stopped: func(_ context.Context, digest string, installed Plan) (stoppedUpgradeUnits, error) {
					excluded()
					stops++
					if digest != proc.digest || installed.Agent.SHA256 != digest || starts != 0 {
						t.Fatal("wrong stopped observation")
					}
					if stops == 2 {
						switch name {
						case "agent_lock_lost":
							journalOK(t, unix.Flock(int(lock.held.Fd()), unix.LOCK_UN))
						case "agent_lock_downgraded":
							journalOK(t, unix.Flock(int(lock.held.Fd()), unix.LOCK_SH|unix.LOCK_NB))
						case "stopped_drift":
							before.node.changed++
						case "host_memory":
							before.meminfo = "MemTotal: 1 kB\n"
						case "stopped_memory":
							before.nodeMemory = "MemoryMax=0"
						case "before_dispatch":
							now = window.started + 1
						}
					}
					return before, nil
				},
				capture: func(step context.Context) (nodeHealthAttempt, error) {
					excluded()
					captures++
					if stops != 1 {
						t.Fatal("baseline outside stopped observations")
					}
					b, err := reader.capture(step, g.BootID, pending.Plan)
					journalOK(t, err)
					a := nodeHealthAttempt{b, 16, fixtureStartOrigin(t, j.data, proof.NodeID)}
					switch name {
					case "deadline":
						now += nodeHealthLimit
					case "lost_units":
						journalOK(t, unix.Flock(int(roots.units.held.Fd()), unix.LOCK_UN))
					case "marker_exchange":
						exchange(j.pending, marker, 0400)
					case "identity_exchange":
						exchange(identity, []byte("identity"), 0600)
					case "canceled":
						cancel()
					}
					return a, nil
				},
				start: func(step context.Context) error {
					if lock.held != nil {
						t.Fatal("agent lock retained at dispatch")
					}
					journalOK(t, unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
					starts++
					if _, ok := step.Deadline(); !ok || stops != 2 || captures != 1 || starts != 1 {
						t.Fatal("start without bounded stopped review")
					}
					now = window.started
					switch name {
					case "before_dispatch":
						now++
					case "after_dispatch":
						now--
					case "start_error":
						return context.DeadlineExceeded
					case "lost_config":
						journalOK(t, unix.Flock(int(roots.config.held.Fd()), unix.LOCK_UN))
					}
					return nil
				},
				recordStarted: func(context.Context) error {
					records++
					if starts != 1 || records != 1 {
						t.Fatal("unexpected started record")
					}
					if name == "record_error" {
						return ErrRecoveryRequired
					}
					return nil
				},
				recordVerified: func(step context.Context) error {
					verifications++
					if _, ok := step.Deadline(); !ok || received != 1 || verifications != 1 || observations != 2 || waits != 1 || records != 1 || starts != 1 {
						t.Fatal("unbound verification")
					}
					switch name {
					case "verify_error":
						return ErrRecoveryRequired
					case "verify_deadline":
						now = window.from + nodeHealthLimit
					case "verify_cancel":
						cancel()
					case "verify_ack_exchange":
						path := state + nodeHealthAckName
						raw, err := os.ReadFile(path)
						journalOK(t, err)
						exchange(path, raw, 0400)
					}
					return nil
				},
				release: func(step context.Context, pid int, p upgradegrant.Publication) error {
					releases++
					if _, ok := step.Deadline(); !ok || step.Err() != nil || releases != 1 || observations != 4 || verifications != 1 || pid != window.pid || p != publication {
						t.Fatal("unbound release")
					}
					switch name {
					case "release_error":
						return ErrRecoveryRequired
					case "release_deadline":
						now = window.from + nodeHealthLimit
					case "release_cancel":
						cancel()
					case "release_ack_exchange":
						exchange(state+nodeHealthAckName, upgradeJSON(t, p.Ack), 0400)
					case "release_marker_exchange":
						exchange(j.pending, marker, 0400)
					case "release_progress":
						write(state+"qualification-progress", []byte("progress"), 0600)
					}
					return nil
				},
				publication: func(step context.Context) (upgradegrant.Publication, int, error) {
					received++
					if _, ok := step.Deadline(); !ok || received != 1 || waits != 1 || observations != 0 {
						t.Fatal("unbound publication")
					}
					pid := window.pid
					switch name {
					case "publication_error":
						return publication, pid, ErrRecoveryRequired
					case "publication_ack":
						publication.Ack.Sequence++
					case "publication_pid":
						pid++
					case "publication_ctime":
						publication.ChangedSec++
					case "publication_exchange":
						exchange(state+nodeHealthAckName, upgradeJSON(t, publication.Ack), 0400)
					case "publication_deadline":
						now = window.from + nodeHealthLimit
					}
					return publication, pid, nil
				},
				prepare: func(step context.Context, registration upgradegrant.HeartbeatRegistration) (func(context.Context) (upgradegrant.HeartbeatConfirmation, error), error) {
					prepares++
					expected := registration.HeartbeatAttempt
					if !registration.Valid() || !registration.Intent.Equal(f.now) ||
						registration.SourceGeneration != proof.Generation.SHA256() || registration.SourceGeneration == g.SHA256() ||
						registration.TargetManifest != auth.Payload.ManifestSHA256 || registration.TargetHelper != g.HelperSHA256 {
						t.Fatal("wrong upgrade registration authority")
					}
					want := upgradegrant.HeartbeatAttempt{Node: proof.NodeID, Certificate: cert, Expires: proof.CertificateExpires, Sequence: 17, Generation: g.SHA256(), Pending: pending}
					if _, ok := step.Deadline(); !ok || step.Err() != nil || prepares != 1 || accepted != 1 || records != 1 || samples != 2 || grants != 0 || expected != want {
						t.Fatal("unbound control-plane registration")
					}
					switch name {
					case "prepare_error":
						return nil, ErrRecoveryRequired
					case "prepare_nil":
						return nil, nil
					case "prepare_cancel":
						cancel()
					case "prepare_deadline":
						now = window.from + nodeHealthLimit
					case "prepare_identity":
						exchange(identity, []byte("identity"), 0600)
					case "prepare_state":
						write(state+"unexpected", nil, 0600)
					}
					return func(step context.Context) (upgradegrant.HeartbeatConfirmation, error) {
						pair, seq := expected.Pending, expected.Sequence
						if grants != 1 {
							t.Fatal("waited before grant")
						}
						waits++
						if _, ok := step.Deadline(); !ok || records != 1 || waits != 1 || pair != pending || seq != 17 {
							t.Fatal("unbound acknowledgement wait")
						}
						now = window.until
						ack := upgradegrant.HeartbeatAck{Version: 1, Node: proof.NodeID, Invocation: window.invocation, Sequence: seq, Generation: g.SHA256(), Pending: pair}
						if name != "missing_ack" {
							write(state+nodeHealthAckName, upgradeJSON(t, ack), 0400)
							var st unix.Stat_t
							journalOK(t, unix.Lstat(state+nodeHealthAckName, &st))
							publication = upgradegrant.Publication{Ack: ack, Device: uint64(st.Dev), Inode: st.Ino, ChangedSec: int64(st.Ctim.Sec), ChangedNsec: int64(st.Ctim.Nsec), Size: st.Size}
						} else {
							// Model a completed publication whose named file has disappeared.
							publication = upgradegrant.Publication{Ack: ack, Device: 1, Inode: 1, ChangedSec: 1, Size: int64(len(upgradeJSON(t, ack)))}
						}
						result := upgradegrant.HeartbeatConfirmation{Attempt: expected, AcceptedAt: f.now}
						switch name {
						case "cp_error":
							return result, ErrRecoveryRequired
						case "cp_mismatch":
							result.Attempt.Sequence++
						case "cp_certificate":
							result.Attempt.Certificate[0]++
						case "cp_expiry":
							result.Attempt.Expires = expected.Expires.AddDate(0, 0, 1)
						case "cp_late":
							result.AcceptedAt = expected.Expires
						case "cp_generation":
							result.Attempt.Generation = strings.Repeat("a", 64)
						case "cp_plan":
							result.Attempt.Pending.Plan = strings.Repeat("b", 64)
						case "cp_authorization":
							result.Attempt.Pending.Authorization = strings.Repeat("c", 64)
						case "cp_node":
							result.Attempt.Node = strings.Repeat("d", 32)
						case "late_exchange":
							exchange(j.pending, marker, 0400)
						case "late_deadline":
							now = window.from + nodeHealthLimit
						}
						return result, nil
					}, nil
				},
				live: runningReportReview{
					observe: func(context.Context, Plan, string) (runningUpgradeUnits, error) {
						if grants == 0 {
							samples++
							if samples == 2 && name == "grant_drift" || samples == 3 && name == "prepare_restart" || samples == 4 && name == "prepare_late_restart" {
								after.nodeProcess.start++
							}
							return after, nil
						}
						observations++
						if observations == 3 && name == "verify_restart" || observations == 4 && name == "verify_late_restart" {
							after.nodeProcess.start++
						}
						if name == "lost_data" && observations == 2 {
							journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN))
						}
						return after, nil
					},
					generation: func(_ context.Context, pid int) (hostruntime.GenerationObservation, error) {
						phase := ""
						if prepares == 1 && grants == 0 {
							phase = "prepare"
						}
						if verifications == 1 {
							phase = "verify"
						}
						if phase != "" {
							switch name {
							case phase + "_generation":
								changed := g
								changed.Kernel += "-changed"
								return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: changed, SHA256: changed.SHA256()}, nil
							case phase + "_probe_error":
								return hostruntime.GenerationObservation{}, ErrRecoveryRequired
							case phase + "_probe_deadline":
								now = window.from + nodeHealthLimit
							case phase + "_probe_exchange":
								if phase == "prepare" {
									exchange(identity, []byte("identity"), 0600)
								} else {
									path := state + nodeHealthAckName
									raw, e := os.ReadFile(path)
									journalOK(t, e)
									exchange(path, raw, 0400)
								}
							}
						}
						if name == "grant_generation" {
							return hostruntime.GenerationObservation{}, ErrRecoveryRequired
						}
						if pid != proc.pid {
							t.Fatal("wrong helper PID")
						}
						return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
					},
				},
			}
			if name == "stable" {
				snapshot, err := scanUpgradeRecords(j.data)
				journalOK(t, err)
				writer, err := pinNodeStart(ctx, j.data, snapshot, proof, plan)
				journalOK(t, err)
				defer func() { journalOK(t, writer.close()) }()
				w.exclusive = writer.verify
				started, verified := w.recordStarted, w.recordVerified
				w.recordStarted = func(step context.Context) error {
					journalOK(t, started(step))
					return writer.record(step, (*os.File).Sync)
				}
				w.recordVerified = func(step context.Context) error {
					journalOK(t, verified(step))
					return writer.recordVerified(step, (*os.File).Sync)
				}
			}
			if name == "agent_lock_missing" {
				w.agentLock = nil
			}
			if name == "release_missing" {
				w.release = nil
			}
			if name == "certificate_missing" {
				w.certificate = [32]byte{}
			}
			if name == "prepare_missing" {
				w.prepare = nil
			}
			if name == "grant_missing" {
				w.grant = nil
			}
			if name == "publication_missing" {
				w.publication = nil
			}
			if name == "verify_missing" {
				w.recordVerified = nil
			}
			got, err := w.run(ctx, roots, proof, plan, target)
			wantRelease := name == "stable" || strings.HasPrefix(name, "release_") && name != "release_missing"
			if releases > 1 || (releases == 1) != wantRelease {
				t.Fatal("incorrect release count", releases)
			}
			if wantRelease || strings.HasPrefix(name, "verify_") && name != "verify_missing" {
				if verifications != 1 {
					t.Fatal("missing verification")
				}
			} else if verifications != 0 {
				t.Fatal("premature verification")
			}
			if name == "stable" {
				for _, file := range []string{nodeStartedName, nodeVerifiedName} {
					raw, readErr := os.ReadFile(attempt + "/" + file)
					journalOK(t, readErr)
					if string(raw) != expected[file] {
						t.Fatal("unexpected journal bytes", file)
					}
				}
				if err != nil || got != g.SHA256() || observations != 4 || waits != 1 || !roots.intact() {
					t.Fatal("incomplete start window", err, stops, captures, starts, records, waits, observations)
				}
				return
			}
			if name == "release_progress" {
				if err != nil || got != g.SHA256() {
					t.Fatal("rejected qualification progress", err)
				}
				return
			}
			if err != ErrRecoveryRequired || got != "" {
				t.Fatal("released incomplete start evidence", err)
			}
			switch name {
			case "release_error", "release_deadline", "release_cancel", "release_authority", "release_ack_exchange", "release_marker_exchange":
			case "verify_restart", "verify_late_restart", "verify_generation", "verify_probe_error", "verify_probe_deadline", "verify_probe_exchange", "verify_error", "verify_deadline", "verify_cancel", "verify_ack_exchange", "verify_authority":
			case "publication_error", "publication_ack", "publication_ctime", "publication_exchange", "publication_deadline":
				if received != 1 || observations != 0 {
					t.Fatal("continued after uncertain publication")
				}
			case "publication_pid":
				if received != 1 || observations != 0 {
					t.Fatal("did not compare publisher with first process")
				}
			case "start_error", "lost_config":
				if starts != 1 || records != 0 || waits != 0 {
					t.Fatal("recorded uncertain start")
				}
			case "record_error":
				if records != 1 || waits != 0 {
					t.Fatal("continued after failed record")
				}
			case "agent_lock_missing":
				if stops != 0 || captures != 0 || starts != 0 {
					t.Fatal("continued without the original agent lock")
				}
			case "agent_lock_lost", "agent_lock_downgraded":
				if stops != 2 || captures != 1 || starts != 0 {
					t.Fatal("unexpected dispatch after loss of agent exclusion", stops, captures, starts)
				}
			case "stage_one_missing", "stage_one_restart", "stage_one_forwarding":
				if captures != 0 || starts != 0 {
					t.Fatal("continued after loss of stage-one continuity")
				}
			case "accept_error", "accept_pid", "grant_identity", "grant_state", "grant_drift", "grant_generation", "stage_one_generation":
				if accepted != 1 || grants != 0 || waits != 0 {
					t.Fatal("granted uncertain attempt")
				}
			case "grant_error", "grant_deadline":
				if grants != 1 || waits != 0 {
					t.Fatal("continued after uncertain grant")
				}
			case "prepare_restart", "prepare_late_restart", "prepare_generation", "prepare_probe_error", "prepare_probe_deadline", "prepare_probe_exchange", "prepare_error", "prepare_nil", "prepare_cancel", "prepare_deadline", "prepare_identity", "prepare_state", "prepare_authority":
				if prepares != 1 || grants != 0 || waits != 0 {
					t.Fatal("granted after uncertain registration")
				}
			case "cp_mismatch", "cp_error", "cp_certificate", "cp_expiry", "cp_late", "cp_generation", "cp_plan", "cp_authorization", "cp_node":
				if waits != 1 || received != 0 {
					t.Fatal("accepted wrong CP result")
				}
			case "post_grant_restart":
				if observations != 1 || received != 1 {
					t.Fatal("missed replacement")
				}
			case "before_dispatch", "after_dispatch", "helper_drift":
				if samples != 1 || grants != 0 {
					t.Fatal("did not reject out-of-window invocation at first sample", observations)
				}
			case "missing_ack", "late_exchange", "late_deadline", "late_authority", "lost_data":
				if waits != 1 {
					t.Fatal("did not reach acknowledgement")
				}
			default:
				if starts != 0 {
					t.Fatal("started without prerequisites")
				}
			}
		})
	}
}
