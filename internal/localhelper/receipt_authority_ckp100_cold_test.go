package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// ckp100Executed is the executor side of one cold or prelaunch-abort call: it
// publishes a fresh receipt at a chosen stamp, or replays an existing one,
// reports the replay marker the executor sets, and holds the response until
// after the grant expired (CKP-18).
type ckp100Executed[R any] struct {
	late *lateReceipt
	// build is the fresh receipt for the command, stamped at.
	build func(at time.Time) R
	// existing is a receipt of an earlier call, returned unchanged.
	existing *R
	// marker reports the replay marker; nil marks a replay by its digest
	// and a fresh receipt by none, as the executor does.
	marker func(R) string
}

func (x *ckp100Executed[R]) execute() (hostruntime.ExecutedReceipt[R], error) {
	var r R
	var at time.Time
	if x.existing != nil {
		x.late.existing = *x.existing
	}
	err := x.late.publish(&at, func() string {
		if x.existing != nil {
			r = *x.existing
		} else {
			r = x.build(at)
		}
		return ckp100JSONSHA(r)
	})
	out := hostruntime.ExecutedReceipt[R]{Result: r}
	switch {
	case x.marker != nil:
		out.ExistingResultSHA256 = x.marker(r)
	case x.existing != nil:
		out.ExistingResultSHA256 = ckp100JSONSHA(r)
	}
	return out, err
}

type ckp100ColdRecoveryFake struct {
	*coldHelperFake
	x     *ckp100Executed[hostruntime.CheckpointColdRecoveryResult]
	calls *int
}

func (f ckp100ColdRecoveryFake) ColdRecoverCheckpointReceipt(context.Context, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointColdRecoveryResult], error) {
	*f.calls++
	return f.x.execute()
}

type ckp100ColdDisposalFake struct {
	*coldDisposerFake
	x     *ckp100Executed[hostruntime.CheckpointColdDisposalResult]
	calls *int
}

func (f ckp100ColdDisposalFake) DisposeCheckpointColdReceipt(context.Context, hostruntime.CheckpointColdDisposalCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointColdDisposalResult], error) {
	*f.calls++
	return f.x.execute()
}

type ckp100ColdLaunchFake struct {
	*coldLaunchRecovererFake
	x     *ckp100Executed[hostruntime.CheckpointColdLaunchRecoveryResult]
	calls *int
}

func (f ckp100ColdLaunchFake) RecoverCheckpointColdLaunchReceipt(context.Context, hostruntime.CheckpointColdLaunchRecoveryCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointColdLaunchRecoveryResult], error) {
	*f.calls++
	return f.x.execute()
}

type ckp100ColdContainedFake struct {
	*coldContainedRecovererFake
	x     *ckp100Executed[hostruntime.CheckpointColdContainedRecoveryResult]
	calls *int
}

func (f ckp100ColdContainedFake) RecoverCheckpointColdContainedReceipt(context.Context, hostruntime.CheckpointColdContainedRecoveryCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointColdContainedRecoveryResult], error) {
	*f.calls++
	return f.x.execute()
}

type ckp100AbortFake struct {
	*prelaunchHelperFake
	x     *ckp100Executed[hostruntime.CheckpointAbortResult]
	calls *int
}

func (f ckp100AbortFake) AbortCheckpointReceipt(context.Context, hostruntime.CheckpointAbortCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointAbortResult], error) {
	*f.calls++
	return f.x.execute()
}

// ckp100ColdFamily describes one handler whose executor decides replay inside
// its own call, with no preparation (CKP-100). Its execution window is the
// grant's.
type ckp100ColdFamily[C any, R any] struct {
	name, path, scope           string
	node, generation, operation string
	command                     C
	sha                         func(C) string
	request                     func(C, executiongrant.Grant) any
	// build is a receipt of command stamped at; foreign is a receipt that
	// is valid for the command but is not this helper's replayed receipt.
	build func(at time.Time) R
	// earliest is the earliest stamp the command accepts.
	earliest time.Time
	// observe, when set, serves the handler's generation qualification.
	observe generationOperation
	manager func(x *ckp100Executed[R], calls *int) persistentRuntime
}

func runCKP100ColdHandler[C any, R any](t *testing.T, f ckp100ColdFamily[C, R]) {
	kinds := []string{
		"stamped_inside_grant", "rev_s3_request", "stamped_at_grant_expiry", "stamped_before_grant", "executor_refused",
		"foreign_trust", "trust_rotated_during_execution", "replayed_existing_receipt", "unmarked_earlier_receipt",
		"marker_names_other_receipt", "node_supplied_marker", "node_supplied_marker_in_command",
	}
	for _, kind := range kinds {
		t.Run(f.name+"/"+kind, func(t *testing.T) {
			t.Parallel()
			now := time.Now().UTC()
			// The grant is issued after the command (within the 5 s issue
			// skew), so an earlier receipt is stamped before it.
			issued := now.Add(300 * time.Millisecond)
			expires := issued.Add(time.Second)
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			grant, err := signer.SignCheckpoint(f.scope, f.sha(f.command), f.node, f.generation, f.operation, issued, expires)
			if err != nil {
				t.Fatal(err)
			}
			late := &lateReceipt{release: expires.Add(100 * time.Millisecond)}
			late.stamp = func() time.Time {
				switch kind {
				case "stamped_at_grant_expiry":
					// The grant is the execution window of these families.
					return grant.Payload.ExpiresAt
				case "stamped_before_grant":
					return grant.Payload.IssuedAt.Add(-time.Nanosecond)
				}
				return grant.Payload.ExpiresAt.Add(-time.Nanosecond)
			}
			x := &ckp100Executed[R]{late: late, build: f.build}
			switch kind {
			case "executor_refused":
				late.err = errors.New("lost before receipt")
			case "replayed_existing_receipt", "unmarked_earlier_receipt", "marker_names_other_receipt":
				// This helper's own receipt for the command from an earlier
				// call, stamped before this grant was issued.
				old := f.build(f.earliest)
				x.existing = &old
				switch kind {
				case "unmarked_earlier_receipt":
					// A REV_S3-shaped executor result carries no marker, so
					// the receipt is decided as fresh: refused, fail-closed.
					x.marker = func(R) string { return "" }
				case "marker_names_other_receipt":
					x.marker = func(R) string { return strings.Repeat("e", 64) }
				}
			}
			calls := 0
			h := &runtimeHandler{manager: f.manager(x, &calls), trust: RuntimeTrust{NodeID: f.node, PublicKey: signer.PublicKey()}, generation: f.observe}
			if h.generation == nil {
				h.generation = func(context.Context) (hostruntime.GenerationObservation, error) {
					t.Error("cleanup authority required launch qualification")
					return hostruntime.GenerationObservation{}, errors.New("unexpected")
				}
			}
			other, _ := executiongrant.GenerateKey()
			otherSigner, _ := executiongrant.NewSigner(other)
			switch kind {
			case "foreign_trust":
				h.trust.PublicKey = otherSigner.PublicKey()
			case "trust_rotated_during_execution":
				late.during = func() { h.trust.PublicKey = otherSigner.PublicKey() }
			}
			raw, _ := json.Marshal(f.request(f.command, grant))
			switch kind {
			case "rev_s3_request":
				// The REV_S3 wire shape, spelled independently of the Go
				// request type: exactly a command and a grant.
				commandRaw, _ := json.Marshal(f.command)
				grantRaw, _ := json.Marshal(grant)
				raw, _ = json.Marshal(map[string]json.RawMessage{"command": commandRaw, "grant": grantRaw})
			case "node_supplied_marker", "node_supplied_marker_in_command":
				// A node cannot claim a replay: no request field carries the
				// marker, and the strict decoder refuses one.
				var body map[string]map[string]any
				_ = json.Unmarshal(raw, &body)
				if kind == "node_supplied_marker" {
					var top map[string]any
					_ = json.Unmarshal(raw, &top)
					top["existing_result_sha256"] = strings.Repeat("e", 64)
					raw, _ = json.Marshal(top)
				} else {
					body["command"]["existing_result_sha256"] = strings.Repeat("e", 64)
					raw, _ = json.Marshal(body)
				}
			}
			request := httptest.NewRequest("POST", checkpointPrefix+f.path, bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			switch kind {
			case "foreign_trust", "node_supplied_marker", "node_supplied_marker_in_command":
				want := map[string]int{"foreign_trust": 403, "node_supplied_marker": 400, "node_supplied_marker_in_command": 400}[kind]
				if response.Code != want || calls != 0 {
					t.Fatalf("%s reached executor: %d calls %d", kind, response.Code, calls)
				}
				return
			}
			if calls != 1 {
				t.Fatal("executor calls", calls)
			}
			if !time.Now().After(grant.Payload.ExpiresAt) {
				t.Fatal("response was built before the grant expired; fixture does not exercise CKP-18")
			}
			switch kind {
			case "stamped_inside_grant", "rev_s3_request", "replayed_existing_receipt":
				var got R
				if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &got) != nil || late.committed == "" || ckp100JSONSHA(got) != late.committed {
					t.Fatalf("durable receipt refused after grant expiry: %d %s", response.Code, response.Body.String())
				}
				if strings.Contains(response.Body.String(), "existing_result_sha256") {
					t.Fatal("replay marker crossed the wire")
				}
			default:
				if response.Code != 409 {
					t.Fatalf("%s not refused: %d %s", kind, response.Code, response.Body.String())
				}
			}
		})
	}
}

// ckp100ColdCommands builds valid commands of the four cold families over one
// abort, with the generation observation that qualifies a cold launch.
func ckp100ColdCommands(t *testing.T) (hostruntime.CheckpointAbortCommand, hostruntime.CheckpointColdRecoveryCommand, hostruntime.GenerationObservation) {
	t.Helper()
	_, a := helperPrelaunchFixture()
	abort := hostruntime.CheckpointAbortResult{Version: 1, Command: a, FenceSHA256: a.FenceSHA256(), SourceExit: a.Refusal.SourceExit, OwnershipRevision: 1, CompletedAt: a.IssuedAt}
	observation := runtimeObservation()
	src := a.Resume.Manifest.Source
	art := observation.Generation.Artifacts
	art.Firecracker, art.Jailer, art.Kernel, art.RootFS, art.DataDisk, art.Initrd = src.FirecrackerSHA256, src.JailerSHA256, src.KernelSHA256, src.RootFSSHA256, src.DataDiskSHA256, src.InitrdSHA256
	raw, _ := json.Marshal(observation.Generation)
	sum := sha256.Sum256(raw)
	observation.SHA256 = hex.EncodeToString(sum[:])
	cold := hostruntime.CheckpointColdRecoveryCommand{Version: 1, MachineCommandSHA256: strings.Repeat("1", 64), Abort: abort, Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), AssignmentEpoch: 1, MachineGeneration: a.Resume.Identity.MachineGeneration + 1, NodeGenerationSHA256: observation.SHA256}, IssuedAt: abort.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
	if !a.Valid() || !cold.Valid() || !observation.Valid() {
		t.Fatal("cold fixture")
	}
	return a, cold, observation
}

// CKP-100: the cold and prelaunch-abort handlers decide a returned durable
// receipt by the executor's replay marker: a fresh receipt by its own
// completion time inside the grant, a replay of the helper's own receipt for
// the command at entry. The response time decides nothing, and a node can
// never supply the marker.
func TestColdAndAbortHandlersDecideByReceiptAndReplayMarker(t *testing.T) {
	a, cold, observation := ckp100ColdCommands(t)
	node := a.Resume.Manifest.Source.NodeID
	// A replayed receipt is stamped when its command was issued. Wait past
	// the grant's 5 s issue skew, so that the stamp cannot verify the new
	// grant: only the replay marker can make it acceptable.
	time.Sleep(5500 * time.Millisecond)
	{
		type R = hostruntime.CheckpointAbortResult
		runCKP100ColdHandler(t, ckp100ColdFamily[hostruntime.CheckpointAbortCommand, R]{
			name: "prelaunch_abort", path: "abort", scope: executiongrant.CheckpointAbortScope,
			node: node, generation: a.Resume.Identity.NodeGenerationSHA256, operation: a.OperationID,
			command: a, sha: hostruntime.CheckpointAbortCommand.SHA256, earliest: a.IssuedAt,
			request: func(c hostruntime.CheckpointAbortCommand, g executiongrant.Grant) any {
				return checkpointAbortRequest{c, g}
			},
			build: func(at time.Time) R {
				return R{Version: 1, Command: a, FenceSHA256: a.FenceSHA256(), SourceExit: a.Refusal.SourceExit, OwnershipRevision: 1, CompletedAt: at}
			},
			manager: func(x *ckp100Executed[R], calls *int) persistentRuntime {
				return ckp100AbortFake{&prelaunchHelperFake{}, x, calls}
			},
		})
	}
	{
		type R = hostruntime.CheckpointColdRecoveryResult
		resumed := ckp100ColdRecoveryResult(t, cold)
		runCKP100ColdHandler(t, ckp100ColdFamily[hostruntime.CheckpointColdRecoveryCommand, R]{
			name: "cold_recovery", path: "cold", scope: executiongrant.CheckpointColdRecoveryScope,
			node: node, generation: cold.Identity.NodeGenerationSHA256, operation: cold.Identity.OperationID,
			command: cold, sha: hostruntime.CheckpointColdRecoveryCommand.SHA256, earliest: cold.IssuedAt,
			request: func(c hostruntime.CheckpointColdRecoveryCommand, g executiongrant.Grant) any {
				return checkpointColdRequest{c, g}
			},
			build:   func(at time.Time) R { r := resumed; r.CompletedAt = at; return r },
			observe: func(context.Context) (hostruntime.GenerationObservation, error) { return observation, nil },
			manager: func(x *ckp100Executed[R], calls *int) persistentRuntime {
				return ckp100ColdRecoveryFake{&coldHelperFake{}, x, calls}
			},
		})
	}
	{
		type R = hostruntime.CheckpointColdDisposalResult
		c := hostruntime.CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt}
		runCKP100ColdHandler(t, ckp100ColdFamily[hostruntime.CheckpointColdDisposalCommand, R]{
			name: "cold_disposal", path: "cold-disposal", scope: executiongrant.CheckpointColdDisposalScope,
			node: node, generation: cold.Identity.NodeGenerationSHA256, operation: c.OperationID,
			command: c, sha: hostruntime.CheckpointColdDisposalCommand.SHA256, earliest: c.IssuedAt,
			request: func(c hostruntime.CheckpointColdDisposalCommand, g executiongrant.Grant) any {
				return checkpointColdDisposalRequest{c, g}
			},
			build: func(at time.Time) R {
				return R{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: c.Cold.SHA256(), NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: at}
			},
			manager: func(x *ckp100Executed[R], calls *int) persistentRuntime {
				return ckp100ColdDisposalFake{&coldDisposerFake{}, x, calls}
			},
		})
	}
	{
		type R = hostruntime.CheckpointColdLaunchRecoveryResult
		c := hostruntime.CheckpointColdLaunchRecoveryCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt, TargetDataLossAcknowledged: true}
		runCKP100ColdHandler(t, ckp100ColdFamily[hostruntime.CheckpointColdLaunchRecoveryCommand, R]{
			name: "cold_launch_recovery", path: "cold-launch-recovery", scope: executiongrant.CheckpointColdLaunchRecoveryScope,
			node: node, generation: cold.Identity.NodeGenerationSHA256, operation: c.OperationID,
			command: c, sha: hostruntime.CheckpointColdLaunchRecoveryCommand.SHA256, earliest: c.IssuedAt,
			request: func(c hostruntime.CheckpointColdLaunchRecoveryCommand, g executiongrant.Grant) any {
				return checkpointColdLaunchRecoveryRequest{c, g}
			},
			build: func(at time.Time) R {
				return R{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: c.Cold.SHA256(), TargetProfileSHA256: strings.Repeat("a", 64), PreparedSHA256: strings.Repeat("b", 64), LaunchedSHA256: strings.Repeat("c", 64), HostBootID: c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 1, StartTicks: 1}, Process: hostruntime.ProcessIdentity{PID: 2, StartTicks: 2}, ExecutorsExited: true, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: at}
			},
			manager: func(x *ckp100Executed[R], calls *int) persistentRuntime {
				return ckp100ColdLaunchFake{&coldLaunchRecovererFake{}, x, calls}
			},
		})
	}
	{
		type R = hostruntime.CheckpointColdContainedRecoveryResult
		c := hostruntime.CheckpointColdContainedRecoveryCommand{TerminationAcknowledged: true, Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt, TargetDataLossAcknowledged: true}
		runCKP100ColdHandler(t, ckp100ColdFamily[hostruntime.CheckpointColdContainedRecoveryCommand, R]{
			name: "cold_contained_recovery", path: "cold-contained-recovery", scope: executiongrant.CheckpointColdContainedRecoveryScope,
			node: node, generation: cold.Identity.NodeGenerationSHA256, operation: c.OperationID,
			command: c, sha: hostruntime.CheckpointColdContainedRecoveryCommand.SHA256, earliest: c.IssuedAt,
			request: func(c hostruntime.CheckpointColdContainedRecoveryCommand, g executiongrant.Grant) any {
				return checkpointColdContainedRecoveryRequest{c, g}
			},
			build: func(at time.Time) R {
				return R{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: c.Cold.SHA256(), TargetProfileSHA256: strings.Repeat("a", 64), PreparedSHA256: strings.Repeat("b", 64), ContainmentSHA256: strings.Repeat("c", 64), HostBootID: c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 1, StartTicks: 1}, Cgroup: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, HelperExited: true, KillIssued: true, KillRequestedAt: c.IssuedAt, DrainedAt: c.IssuedAt, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: at}
			},
			manager: func(x *ckp100Executed[R], calls *int) persistentRuntime {
				return ckp100ColdContainedFake{&coldContainedRecovererFake{}, x, calls}
			},
		})
	}
}

// ckp100ColdRecoveryResult is a valid cold launch receipt for c, started when
// c was issued.
func ckp100ColdRecoveryResult(t *testing.T, c hostruntime.CheckpointColdRecoveryCommand) hostruntime.CheckpointColdRecoveryResult {
	t.Helper()
	m := c.Abort.Command.Resume.Manifest
	boot := "21234567-89ab-cdef-0123-456789abcdee"
	status := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: m.Source.NetworkMode, OperationID: c.Identity.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("f", 64), State: "running", GuestBootID: boot, StartedAt: c.IssuedAt, RuntimeProfile: &m.Resources, RuntimeProfileSHA256: m.Resources.SHA256(), Evidence: hostruntime.Evidence{GuestReady: true, BlockProbeVerified: true, VMState: "Running", GuestBootID: boot, RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}}}
	r := hostruntime.CheckpointColdRecoveryResult{Version: 1, Command: c, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.Identity.OperationID, CommandSHA256: c.SHA256(), HostBootID: m.Compatibility.HostBootID, PID: 100, StartTicks: 123, CgroupDevice: 1, CgroupInode: 2}, CurrentCompatibility: m.Compatibility, CompletedAt: c.IssuedAt, ProcessStateLost: true}
	if !r.ValidFor(c) {
		t.Fatal("cold recovery receipt fixture")
	}
	return r
}
