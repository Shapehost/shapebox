//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestprotocol"
)

// scriptedShutdown follows one branch of persistentSession.Shutdown
// (persistent_shutdown_linux.go): it journals through the production
// recordShutdown callback in the same order and with the same evidence that
// branch produces, then returns the final evidence. Records, the stop intent
// and the stopped record are written by the production StopAuthorized,
// recordShutdown and stopLocked.
type scriptedShutdown struct {
	fakePersistent
	script string
}

func (b *scriptedShutdown) Shutdown(_ context.Context, e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	exited := func(code int, forced bool) {
		e.ProcessExited = true
		e.ExitCode = &code
		e.Forced = forced
	}
	// shutdownProtocol: a ready probe with an epoch journals the request
	// before sending it; an accepted response sets the guest flags.
	request := func(accepted bool) error {
		q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: e.StopOperationID, StartOperationID: e.StartOperationID, StartCommandSHA256: e.StartCommandSHA256, GuestBootID: e.GuestBootID, AgentEpoch: strings.Repeat("e", 32)}
		e.AgentEpoch = q.AgentEpoch
		e.RequestSHA256 = q.SHA256()
		if err := record("request", e); err != nil {
			return err
		}
		e.GuestAccepted, e.GuestDrained, e.GuestSynced = accepted, accepted, accepted
		return nil
	}
	// The process outlived the wait: fallback is journaled before cleanup.
	fallback := func() error {
		e.Outcome = "unconfirmed_exit"
		return record("fallback", e)
	}
	var err error
	switch b.script {
	case "graceful", "graceful-filesystems":
		if err = request(true); err != nil {
			return e, err
		}
		exited(0, false)
		e.Outcome = "guest_shutdown_observed"
		if b.script == "graceful-filesystems" {
			proof := FilesystemCleanEvidence{Version: 1, Scope: "ext4_superblock_clean_v1", UUID: strings.Repeat("a", 32), FilesystemBytes: 128 << 20, BlockSize: 4096, SuperblockSHA256: strings.Repeat("b", 64), CleanlyUnmounted: true, ChecksumVerified: true, OrphansAbsent: true, ErrorsAbsent: true}
			root, data := proof, proof
			e.RootFilesystem, e.DataFilesystem = &root, &data
		}
	case "early-exit":
		exited(0, false)
		e.Outcome = "unconfirmed_exit"
	case "request-unconfirmed":
		if err = request(false); err != nil {
			return e, err
		}
		exited(0, false)
		e.Outcome = "unconfirmed_exit"
	case "fallback-forced":
		if err = fallback(); err != nil {
			return e, err
		}
		exited(-1, true)
		e.Outcome = "forced_termination"
	case "request-fallback":
		if err = request(false); err != nil {
			return e, err
		}
		if err = fallback(); err != nil {
			return e, err
		}
		exited(0, false)
		e.Outcome = "unconfirmed_exit"
	case "request-fallback-forced":
		if err = request(true); err != nil {
			return e, err
		}
		if err = fallback(); err != nil {
			return e, err
		}
		exited(-1, true)
		e.Outcome = "forced_termination"
	case "request-cleanup-failure":
		// The guest acknowledged and exited, but host cleanup failed:
		// Shutdown returns an error, so StopAuthorized writes no stop.
		if err = request(true); err != nil {
			return e, err
		}
		exited(0, false)
		e.Outcome = "guest_shutdown_observed"
		return e, errors.New("cleanup failed")
	default:
		panic(b.script)
	}
	return e, nil
}

var shutdownScripts = map[string][]string{
	"graceful":                {"intent", "request"},
	"graceful-filesystems":    {"intent", "request"},
	"early-exit":              {"intent"},
	"request-unconfirmed":     {"intent", "request"},
	"fallback-forced":         {"intent", "fallback"},
	"request-fallback":        {"intent", "request", "fallback"},
	"request-fallback-forced": {"intent", "request", "fallback"},
}

const shutdownStopID = "ffffffffffffffffffffffffffffffff"

// shutdownInventoryFixture is one owner with one running ordinary start.
func shutdownInventoryFixture(t *testing.T) (RecoveryInventoryRequest, string, string) {
	t.Helper()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	return q, filepath.Join(q.FleetProfile.Workspace, "fleet", owner), owner
}

// stopAuthorizedInFixture runs the production authorized stop of the
// fixture's running start against its owner workspace.
func stopAuthorizedInFixture(t *testing.T, workspace, id, script string) (PersistentStatus, error) {
	t.Helper()
	var started PersistentStatus
	raw, e := os.ReadFile(filepath.Join(workspace, "persistent", id+".started.json"))
	if e != nil || json.Unmarshal(raw, &started) != nil {
		t.Fatal("started fixture", e)
	}
	m := &PersistentManager{ctx: context.Background(), p: Profile{Workspace: workspace}, active: started, session: &scriptedShutdown{script: script}}
	return m.StopAuthorized(context.Background(), id, started.CommandSHA256, shutdownStopID)
}

func requireShutdownRefusal(t *testing.T, q RecoveryInventoryRequest, reason, path string) {
	t.Helper()
	_, e := InspectRecoveryInventory(context.Background(), q)
	var refusal *RecoveryInventoryRefusal
	if !errors.As(e, &refusal) || !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("not refused: %v", e)
	}
	if reason != "" && (refusal.Reason != reason || (path != "" && refusal.Path != path)) {
		t.Fatalf("refusal %q at %q, want %q at %q", refusal.Reason, refusal.Path, reason, path)
	}
}

// TestRebootInventoryAuthorizedStopClosures accepts each terminal record set
// StopAuthorized can leave, binds each record to the owner and its start
// route, and replays to the same graph.
func TestRebootInventoryAuthorizedStopClosures(t *testing.T) {
	for script, phases := range shutdownScripts {
		t.Run(script, func(t *testing.T) {
			q, workspace, owner := shutdownInventoryFixture(t)
			stopped, err := stopAuthorizedInFixture(t, workspace, owner, script)
			if err != nil || stopped.Shutdown == nil || !stopped.ValidObservation() {
				t.Fatal("authorized stop", err)
			}
			entries, err := os.ReadDir(filepath.Join(workspace, persistentShutdownFamily))
			if err != nil || len(entries) != len(phases) {
				t.Fatal("writer record set", entries, err)
			}
			graph, err := InspectRecoveryInventory(context.Background(), q)
			if err != nil || !graph.Valid() {
				t.Fatal(err)
			}
			nodes := map[string]RecoveryGraphNode{}
			for _, n := range graph.Nodes {
				nodes[n.Path] = n
			}
			edges := map[string]bool{}
			for _, edge := range graph.Edges {
				edges[edge.Kind+" "+edge.From+" "+edge.To] = true
			}
			for _, phase := range phases {
				name := "fleet/" + owner + "/" + persistentShutdownFamily + "/" + owner + "." + phase + ".json"
				if n, ok := nodes[name]; !ok || n.Kind != "intent" || n.OwnerOperationID != owner || n.UID != 0 || n.Mode != 0600 {
					t.Fatalf("record %s not bound: %#v", name, n)
				}
				if !edges["command_parent "+name+" fleet/"+owner+".json"] {
					t.Fatalf("record %s has no route edge", name)
				}
			}
			if n := nodes["fleet/"+owner+"/persistent/"+owner+".stopped.json"]; n.Kind != "result" {
				t.Fatal("terminal stop not inventoried")
			}
			again, err := InspectRecoveryInventory(context.Background(), q)
			if err != nil || again.SHA256() != graph.SHA256() {
				t.Fatal("read-only replay differs", err)
			}
		})
	}
}

func shutdownRecordJSON(t *testing.T, workspace, id, phase string, record any) {
	t.Helper()
	raw, e := json.Marshal(record)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(workspace, persistentShutdownFamily, id+"."+phase+".json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
}

func readShutdownRecord(t *testing.T, workspace, id, phase string) shutdownRecord {
	t.Helper()
	var r shutdownRecord
	raw, e := os.ReadFile(filepath.Join(workspace, persistentShutdownFamily, id+"."+phase+".json"))
	if e != nil || json.Unmarshal(raw, &r) != nil {
		t.Fatal("record", phase, e)
	}
	return r
}

// stripShutdownEvidence rewrites the terminal stop as another stop path would
// have written it: stopped, without the shutdown evidence.
func stripShutdownEvidence(t *testing.T, w, o string) {
	t.Helper()
	var stopped PersistentStatus
	raw, _ := os.ReadFile(filepath.Join(w, "persistent", o+".stopped.json"))
	if json.Unmarshal(raw, &stopped) != nil || stopped.Shutdown == nil {
		t.Fatal("stopped")
	}
	stopped.Shutdown = nil
	raw, _ = json.Marshal(stopped)
	if e := os.WriteFile(filepath.Join(w, "persistent", o+".stopped.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
}

// TestRebootInventoryRefusesNonTerminalOrDifferingShutdownRecords pins every
// refused shape against an otherwise accepted closure.
func TestRebootInventoryRefusesNonTerminalOrDifferingShutdownRecords(t *testing.T) {
	type tc struct {
		script string
		mutate func(t *testing.T, workspace, owner string)
		reason string
		path   string // relative to fleet/<owner>/; "" = do not check
	}
	family := persistentShutdownFamily + "/"
	cases := map[string]tc{
		"missing-intent":          {"graceful", func(t *testing.T, w, o string) { os.Remove(filepath.Join(w, family, o+".intent.json")) }, RecoveryRefusalMissingShutdownProvenance, family + "intent"},
		"missing-request":         {"graceful", func(t *testing.T, w, o string) { os.Remove(filepath.Join(w, family, o+".request.json")) }, RecoveryRefusalMissingShutdownProvenance, family + "request"},
		"missing-forced-fallback": {"fallback-forced", func(t *testing.T, w, o string) { os.Remove(filepath.Join(w, family, o+".fallback.json")) }, RecoveryRefusalMissingShutdownProvenance, family + "fallback"},
		"all-records-removed": {"graceful", func(t *testing.T, w, o string) {
			if e := os.RemoveAll(filepath.Join(w, persistentShutdownFamily)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalMissingShutdownProvenance, "persistent/stopped"},
		// The exact fallback the final evidence would imply: refused only
		// because a guest-observed shutdown never takes the fallback branch.
		"fallback-after-guest-shutdown": {"graceful", func(t *testing.T, w, o string) {
			var stopped PersistentStatus
			raw, _ := os.ReadFile(filepath.Join(w, "persistent", o+".stopped.json"))
			if json.Unmarshal(raw, &stopped) != nil || stopped.Shutdown == nil {
				t.Fatal("stopped")
			}
			shutdownRecordJSON(t, w, o, "fallback", shutdownRecord{Version: 1, Phase: "fallback", Evidence: shutdownFallbackEvidence(*stopped.Shutdown)})
		}, RecoveryRefusalShutdownRecord, family + "fallback"},
		"request-without-request-hash": {"early-exit", func(t *testing.T, w, o string) {
			r := readShutdownRecord(t, w, o, "intent")
			r.Phase = "request"
			shutdownRecordJSON(t, w, o, "request", r)
		}, RecoveryRefusalShutdownRecord, family + "request"},
		"legacy-complete-phase": {"graceful", func(t *testing.T, w, o string) {
			r := readShutdownRecord(t, w, o, "intent")
			r.Phase = "complete"
			shutdownRecordJSON(t, w, o, "complete", r)
		}, RecoveryRefusalShutdownRecord, family + "complete"},
		"foreign-name": {"graceful", func(t *testing.T, w, o string) {
			os.WriteFile(filepath.Join(w, family, "foreign.json"), []byte("{}"), 0600)
		}, RecoveryRefusalShutdownRecord, family + "foreign.json"},
		"nested-empty-directory": {"graceful", func(t *testing.T, w, o string) {
			if e := os.Mkdir(filepath.Join(w, family, o), 0700); e != nil {
				t.Fatal(e)
			}
		}, "", ""}, // refused by the generic empty-descendant rule
		"nested-record": {"graceful", func(t *testing.T, w, o string) {
			os.Mkdir(filepath.Join(w, family, o), 0700)
			os.WriteFile(filepath.Join(w, family, o, "intent.json"), []byte("{}"), 0600)
		}, RecoveryRefusalShutdownRecord, family + o32 + "/intent.json"},
		"intent-stop-identity-differs": {"graceful", func(t *testing.T, w, o string) {
			r := readShutdownRecord(t, w, o, "intent")
			r.Evidence.StopOperationID = strings.Repeat("9", 32)
			shutdownRecordJSON(t, w, o, "intent", r)
		}, RecoveryRefusalShutdownRecord, family + "intent"},
		"intent-carries-request": {"graceful", func(t *testing.T, w, o string) {
			shutdownRecordJSON(t, w, o, "intent", shutdownRecord{Version: 1, Phase: "intent", Evidence: readShutdownRecord(t, w, o, "request").Evidence})
		}, RecoveryRefusalShutdownRecord, family + "intent"},
		"request-epoch-differs": {"graceful", func(t *testing.T, w, o string) {
			r := readShutdownRecord(t, w, o, "request")
			r.Evidence.AgentEpoch = strings.Repeat("7", 32)
			shutdownRecordJSON(t, w, o, "request", r)
		}, RecoveryRefusalShutdownRecord, family + "request"},
		"fallback-claims-exit": {"request-fallback-forced", func(t *testing.T, w, o string) {
			r := readShutdownRecord(t, w, o, "fallback")
			r.Evidence.ProcessExited = true
			shutdownRecordJSON(t, w, o, "fallback", r)
		}, RecoveryRefusalShutdownRecord, family + "fallback"},
		"fallback-guest-flags-differ": {"request-fallback-forced", func(t *testing.T, w, o string) {
			r := readShutdownRecord(t, w, o, "fallback")
			r.Evidence.GuestSynced = false
			shutdownRecordJSON(t, w, o, "fallback", r)
		}, RecoveryRefusalShutdownRecord, family + "fallback"},
		"phase-field-differs": {"graceful", func(t *testing.T, w, o string) {
			r := readShutdownRecord(t, w, o, "request")
			r.Phase = "intent"
			shutdownRecordJSON(t, w, o, "request", r)
		}, RecoveryRefusalShutdownRecord, family + "request"},
		"record-version": {"graceful", func(t *testing.T, w, o string) {
			r := readShutdownRecord(t, w, o, "intent")
			r.Version = 2
			shutdownRecordJSON(t, w, o, "intent", r)
		}, RecoveryRefusalShutdownRecord, family + "intent"},
		"unknown-field": {"graceful", func(t *testing.T, w, o string) {
			os.WriteFile(filepath.Join(w, family, o+".intent.json"), []byte(`{"version":1,"phase":"intent","evidence":{},"extra":1}`), 0600)
		}, "", ""},
		"oversize-record": {"graceful", func(t *testing.T, w, o string) {
			raw, _ := json.Marshal(readShutdownRecord(t, w, o, "intent"))
			os.WriteFile(filepath.Join(w, family, o+".intent.json"), append(raw, []byte(strings.Repeat(" ", shutdownRecordBound))...), 0600)
		}, RecoveryRefusalShutdownRecord, family + "intent"},
		"record-mode":     {"graceful", func(t *testing.T, w, o string) { os.Chmod(filepath.Join(w, family, o+".intent.json"), 0644) }, "", ""},
		"record-owner":    {"graceful", func(t *testing.T, w, o string) { os.Chown(filepath.Join(w, family, o+".intent.json"), 65536, 65536) }, "", ""},
		"directory-mode":  {"graceful", func(t *testing.T, w, o string) { os.Chmod(filepath.Join(w, persistentShutdownFamily), 0750) }, RecoveryRefusalShutdownRecord, persistentShutdownFamily},
		"directory-owner": {"graceful", func(t *testing.T, w, o string) { os.Chown(filepath.Join(w, persistentShutdownFamily), 65536, 65536) }, RecoveryRefusalShutdownRecord, persistentShutdownFamily},
		// Records of a start that has no persistent stop at all.
		"orphan-start": {"graceful", func(t *testing.T, w, o string) {
			for _, phase := range []string{"intent", "request"} {
				r := readShutdownRecord(t, w, o, phase)
				r.Evidence.StartOperationID = strings.Repeat("8", 32)
				shutdownRecordJSON(t, w, strings.Repeat("8", 32), phase, r)
			}
		}, RecoveryRefusalUnfinishedShutdown, ""},
		// Another path completed the stop without the shutdown evidence.
		"stopped-without-evidence": {"graceful", stripShutdownEvidence, RecoveryRefusalUnfinishedShutdown, family + "intent"},
		// The same with the intent as the only record (early exit).
		"intent-only-beside-stopped-without-evidence": {"early-exit", stripShutdownEvidence, RecoveryRefusalUnfinishedShutdown, family + "intent"},
		// Provenance is required for every outcome, not only a guest-observed one.
		"all-records-removed-early-exit": {"early-exit", func(t *testing.T, w, o string) {
			if e := os.RemoveAll(filepath.Join(w, persistentShutdownFamily)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalMissingShutdownProvenance, "persistent/stopped"},
		"all-records-removed-forced": {"fallback-forced", func(t *testing.T, w, o string) {
			if e := os.RemoveAll(filepath.Join(w, persistentShutdownFamily)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalMissingShutdownProvenance, "persistent/stopped"},
		// A well-formed record under a name that is not an operation id.
		"record-name-not-operation-id": {"graceful", func(t *testing.T, w, o string) {
			shutdownRecordJSON(t, w, "zz", "intent", readShutdownRecord(t, w, o, "intent"))
		}, RecoveryRefusalShutdownRecord, family + "zz.intent.json"},
		// Not writable by the owner, but still not the writer's exact 0700.
		"directory-mode-0500": {"graceful", func(t *testing.T, w, o string) { os.Chmod(filepath.Join(w, persistentShutdownFamily), 0500) }, RecoveryRefusalShutdownRecord, persistentShutdownFamily},
	}
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c := cases[name]
		t.Run(name, func(t *testing.T) {
			q, workspace, owner := shutdownInventoryFixture(t)
			if _, err := stopAuthorizedInFixture(t, workspace, owner, c.script); err != nil {
				t.Fatal(err)
			}
			if _, err := InspectRecoveryInventory(context.Background(), q); err != nil {
				t.Fatal("baseline closure refused", err)
			}
			c.mutate(t, workspace, owner)
			path := ""
			switch {
			case c.path == "persistent/stopped":
				path = "fleet/" + owner + "/persistent/" + owner + ".stopped.json"
			case c.path == persistentShutdownFamily:
				path = "fleet/" + owner + "/" + persistentShutdownFamily
			case strings.HasSuffix(c.path, "/intent") || strings.HasSuffix(c.path, "/request") || strings.HasSuffix(c.path, "/fallback") || strings.HasSuffix(c.path, "/complete"):
				phase := c.path[strings.LastIndex(c.path, "/")+1:]
				path = "fleet/" + owner + "/" + persistentShutdownFamily + "/" + owner + "." + phase + ".json"
			case c.path != "":
				path = "fleet/" + owner + "/" + c.path
			}
			requireShutdownRefusal(t, q, c.reason, path)
		})
	}
}

const o32 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// TestRebootInventoryAuthorizedStopOfRestartedStart stops a restarted start
// whose operation id differs from its owner's. Its records are named by and
// bound to that start's own route, not the owner's.
func TestRebootInventoryAuthorizedStopOfRestartedStart(t *testing.T) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	next := strings.Repeat("c", 32)
	original := add(owner, owner, 65536)
	add(owner, next, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	root := q.FleetProfile.Workspace
	base := "fleet/" + owner + "/"
	var started PersistentStatus
	raw, e := os.ReadFile(filepath.Join(root, base, "persistent", owner+".started.json"))
	if e != nil || json.Unmarshal(raw, &started) != nil {
		t.Fatal(e)
	}
	inventoryJSON(t, root, base+"persistent/"+owner+".stop-intent.json", started)
	inventoryJSON(t, root, base+"persistent/"+owner+".stopped.json", stoppedObservation(started))
	hash := sha256.Sum256([]byte("retained-disk"))
	record := restartRecord{Version: 1, Scope: "persistent_linux_restart", Spec: RestartSpec{OperationID: next, CommandSHA256: original.CommandSHA256, PreviousOperationID: owner, PreviousCommandSHA256: original.CommandSHA256, DiskOwnerOperationID: owner, Generation: 2}, ProfileSHA256: original.ProfileSHA256, RuntimeProfile: q.FleetProfile.RuntimeProfile, RuntimeProfileSHA256: q.FleetProfile.RuntimeProfileSHA256, Root: retainedDiskSeal{SHA256: hex.EncodeToString(hash[:]), Bytes: 13, Device: original.RootDisk.Device, Inode: original.RootDisk.Inode}, Data: retainedDiskSeal{SHA256: hex.EncodeToString(hash[:]), Bytes: 13, Device: original.DataDisk.Device, Inode: original.DataDisk.Inode}, PreparedAt: started.StartedAt.Add(2 * time.Minute)}
	for _, suffix := range []string{".intent.json", ".prepared.json", ".launch.json", ".successor.json", ".retired.json"} {
		id := next
		if suffix == ".successor.json" || suffix == ".retired.json" {
			id = owner
		}
		inventoryJSON(t, root, base+"persistent-lineage/"+id+suffix, record)
	}
	if e = os.RemoveAll(filepath.Join(root, base, "persistent-disks", owner)); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectRecoveryInventory(context.Background(), q); e != nil {
		t.Fatal("restarted fixture", e)
	}
	if _, e = stopAuthorizedInFixture(t, filepath.Join(root, "fleet", owner), next, "request-fallback-forced"); e != nil {
		t.Fatal("authorized stop", e)
	}
	graph, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || !graph.Valid() {
		t.Fatal(e)
	}
	edges := map[string]bool{}
	for _, edge := range graph.Edges {
		edges[edge.Kind+" "+edge.From+" "+edge.To] = true
	}
	for _, phase := range shutdownScripts["request-fallback-forced"] {
		name := base + persistentShutdownFamily + "/" + next + "." + phase + ".json"
		if !edges["command_parent "+name+" fleet/"+next+".json"] || edges["command_parent "+name+" fleet/"+owner+".json"] {
			t.Fatalf("record %s not bound to its own start route", name)
		}
	}
	// The original start's ordinary stop carries no evidence and needs none,
	// but provenance renamed to it is refused.
	if e = os.Rename(filepath.Join(root, base, persistentShutdownFamily, next+".intent.json"), filepath.Join(root, base, persistentShutdownFamily, owner+".intent.json")); e != nil {
		t.Fatal(e)
	}
	requireShutdownRefusal(t, q, "", "")
}

// TestRebootInventoryRefusesAuthorizedStopRetriedAfterCleanupFailure pins a
// reachable writer path whose records the final evidence does not cover. A
// first StopAuthorized journals the request, the guest exits, and host cleanup
// fails, so no stop is written. A retry on the same session sees the process
// already exited and completes with early-exit evidence S that has no request
// hash. The stop is terminal, but the request record is not derivable from S,
// so the inventory refuses it rather than accept provenance S does not bind.
func TestRebootInventoryRefusesAuthorizedStopRetriedAfterCleanupFailure(t *testing.T) {
	q, workspace, owner := shutdownInventoryFixture(t)
	var started PersistentStatus
	raw, e := os.ReadFile(filepath.Join(workspace, "persistent", owner+".started.json"))
	if e != nil || json.Unmarshal(raw, &started) != nil {
		t.Fatal("started fixture", e)
	}
	backend := &scriptedShutdown{script: "request-cleanup-failure"}
	m := &PersistentManager{ctx: context.Background(), p: Profile{Workspace: workspace}, active: started, session: backend}
	if _, e = m.StopAuthorized(context.Background(), owner, started.CommandSHA256, shutdownStopID); e == nil {
		t.Fatal("failed cleanup completed the stop")
	}
	requireShutdownRefusal(t, q, RecoveryRefusalUnfinishedShutdown, "fleet/"+owner+"/"+persistentShutdownFamily+"/"+owner+".intent.json")
	backend.script = "early-exit"
	stopped, e := m.StopAuthorized(context.Background(), owner, started.CommandSHA256, shutdownStopID)
	if e != nil || stopped.Shutdown == nil || stopped.Shutdown.RequestSHA256 != "" {
		t.Fatal("retry", e)
	}
	requireShutdownRefusal(t, q, RecoveryRefusalShutdownRecord, "fleet/"+owner+"/"+persistentShutdownFamily+"/"+owner+".request.json")
}

// TestRebootInventoryAuthorizedStopCrashRows kills the production authorized
// stop before each durable operation it performs (the state a power loss
// leaves once every earlier operation is durable) and inventories the root.
// The root is accepted only before any shutdown record exists (a running
// owner, possibly with an empty family directory) or once the stopped record's
// bytes are written (a kill before its fsync leaves the complete record in the
// page cache, one outcome of that power loss; the other, an empty file, is the
// row before it); every state in between is refused, and while no stop record
// exists it is refused as an unfinished shutdown.
func TestRebootInventoryAuthorizedStopCrashRows(t *testing.T) {
	errKilled := errors.New("killed")
	for _, script := range []string{"graceful", "early-exit", "request-fallback-forced", "fallback-forced"} {
		t.Run(script, func(t *testing.T) {
			var ops []durableOp
			run := func(kill int) error {
				q, workspace, owner := shutdownInventoryFixture(t)
				seen := 0
				durableHook = func(op durableOp) error {
					if op.Done {
						return nil
					}
					if kill >= 0 && seen >= kill {
						seen++
						return errKilled
					}
					seen++
					if kill < 0 {
						ops = append(ops, op)
					}
					return nil
				}
				_, err := stopAuthorizedInFixture(t, workspace, owner, script)
				durableHook = nil
				if kill < 0 {
					return err
				}
				intent, stopIntent, stopped := -1, -1, -1
				for i, op := range ops {
					switch {
					case op.Kind == "create" && op.Label == "exclusive:"+owner+".intent.json" && intent < 0:
						intent = i
					case op.Kind == "create" && op.Label == "exclusive:"+owner+".stop-intent.json":
						stopIntent = i
					case op.Kind == "write" && op.Label == "exclusive:"+owner+".stopped.json":
						stopped = i
					}
				}
				if intent < 0 || stopIntent < intent || stopped < stopIntent {
					t.Fatalf("writer order changed: %+v", ops)
				}
				_, inspectErr := InspectRecoveryInventory(context.Background(), q)
				switch {
				case kill <= intent || kill > stopped:
					if inspectErr != nil {
						t.Fatalf("kill %d (%s %s): consistent root refused: %v", kill, ops[min(kill, len(ops)-1)].Kind, ops[min(kill, len(ops)-1)].Label, inspectErr)
					}
				case kill <= stopIntent:
					var refusal *RecoveryInventoryRefusal
					if !errors.As(inspectErr, &refusal) || refusal.Reason != RecoveryRefusalUnfinishedShutdown {
						t.Fatalf("kill %d (%s): want unfinished shutdown, got %v", kill, ops[kill].Label, inspectErr)
					}
				default:
					if !errors.Is(inspectErr, ErrRecoveryRequired) {
						t.Fatalf("kill %d (%s): interrupted stop accepted: %v", kill, ops[kill].Label, inspectErr)
					}
				}
				return err
			}
			t.Cleanup(func() { durableHook = nil })
			if err := run(-1); err != nil {
				t.Fatal("unkilled stop", err)
			}
			total := len(ops)
			for kill := 0; kill <= total; kill++ {
				err := run(kill)
				if kill < total && !errors.Is(err, errKilled) {
					t.Fatalf("kill %d not observed by the writer: %v", kill, err)
				}
			}
		})
	}
}

// rebootInventoryPersistentFamilies classifies every "persistent-*" literal
// in the runtime sources. A family is supported by the inventory, refused by
// name with a recorded reason, or not an owner record family at all. The
// gap fixed here (persistent-shutdown refused as unsupported_family since the
// first reader) was invisible because no guard covered these names.
var rebootInventoryRefusedPersistentFamilies = map[string]string{
	// Only a completed delete writes it; the owner is then a released,
	// deleted machine with no control-plane registration class.
	persistentDeletionFamily: RecoveryRefusalDeletedOwnerHistory,
	// Dead-owner recovery journal (persistent_recovery.go): no adapter.
	"persistent-recovery": "unsupported_family",
	// Only probed for absence by cold and transition paths; no writer.
	"persistent-restarts": "unsupported_family",
}

var rebootInventoryNonFamilyPersistentLiterals = map[string]string{
	"persistent-network": "root-level shared pool directory (validated by the network adapter)",
	"persistent-ready":   "guest ready-probe request ID",
	"persistent-block":   "guest exec request ID",
}

func TestRebootInventoryPersistentFamiliesClassified(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`"(persistent-[a-z]+(?:-[a-z]+)*)"`)
	found := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range literal.FindAllStringSubmatch(string(raw), -1) {
			found[m[1]] = true
		}
	}
	found[persistentShutdownFamily] = true
	found[persistentDeletionFamily] = true
	for family := range found {
		_, refused := rebootInventoryRefusedPersistentFamilies[family]
		_, other := rebootInventoryNonFamilyPersistentLiterals[family]
		supported := inventorySupportedFamily(family)
		if refused && supported || other && supported || refused && other {
			t.Errorf("%s classified twice", family)
		}
		if !refused && !other && !supported {
			t.Errorf("runtime literal %s is neither an inventoried family, a refused family nor a non-family name", family)
		}
	}
	for family := range rebootInventoryRefusedPersistentFamilies {
		if !found[family] {
			t.Errorf("refused family %s no longer appears in runtime sources", family)
		}
	}
	if !inventorySupportedFamily(persistentShutdownFamily) {
		t.Error("persistent-shutdown is not inventoried")
	}
}

// TestRebootInventoryRefusesPersistentFamiliesByName places each refused
// persistent family, empty and with one record, in an otherwise valid root
// and requires the recorded typed refusal naming the family directory.
func TestRebootInventoryRefusesPersistentFamiliesByName(t *testing.T) {
	families := make([]string, 0, len(rebootInventoryRefusedPersistentFamilies))
	for family := range rebootInventoryRefusedPersistentFamilies {
		families = append(families, family)
	}
	sort.Strings(families)
	for _, family := range families {
		for _, withRecord := range []bool{false, true} {
			t.Run(family+map[bool]string{false: "/empty", true: "/record"}[withRecord], func(t *testing.T) {
				q, workspace, owner := shutdownInventoryFixture(t)
				if _, err := InspectRecoveryInventory(context.Background(), q); err != nil {
					t.Fatal("baseline refused", err)
				}
				dir := filepath.Join(workspace, family)
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if withRecord {
					inventoryJSON(t, q.FleetProfile.Workspace, "fleet/"+owner+"/"+family+"/"+owner+".receipt.json", DeleteReceipt{Version: 1})
				}
				requireShutdownRefusal(t, q, rebootInventoryRefusedPersistentFamilies[family], "fleet/"+owner+"/"+family)
			})
		}
	}
}
