//go:build linux

package localhelper

// SEC-15 part 4 at the helper routes. Each route below verifies one grant
// family with the exact scope, command hash (which carries the owner), node,
// node generation and operation of its request. The matrix sends the route,
// for the same bound fields, a valid grant of every other scope that can be
// signed over them: every one is refused before the manager. The route is
// not one-shot itself: an identical grant reaches the manager again, whose
// journal answers it (internal/hostruntime grant_replay_restart_part4_linux_test.go).
// The request decoder is strict: an unknown field at the top level, in the
// grant or in the signed payload, or a second JSON value, is refused before
// the manager, while the same body decoded and encoded again is accepted. An
// expired grant is refused. Routes that act on the current runtime (snapshot
// export read) bind the current generation and refuse a replay after a
// reboot; historical cleanup routes (checkpoint cleanup and collect, cold
// disposal, publication-restore abort, warm file stream) do not consult the
// current generation by design and rely on their journals. The read-only
// suspend recovery probe (CKP-105 follow-up S2) is historical too: it must
// observe an owner that a helper restart or a reboot lost. The suspend abort
// (S3) binds the current generation: it acts on a live paused guest. The R4
// residue disposal (S5b) is historical: no guest is involved, and its owner is
// the one a helper restart or a reboot lost. The read-only checkpoint damage
// probe (CKP-10 S1) is historical, like the refusal probe.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// sec15P4Scopes is every scope in executiongrant. Scopes that need their own
// id fields (stop, delete, exec, file, PTY, desktop, preview and the ordinary
// file stream) cannot be signed over the bound fields alone and are skipped
// by the matrix; the executiongrant matrix covers them.
var sec15P4Scopes = []string{
	executiongrant.Scope, executiongrant.StopScope, executiongrant.DeleteScope, executiongrant.ExecScope, executiongrant.FileScope, executiongrant.PTYScope, executiongrant.PTYDiscoveryScope,
	executiongrant.ExecJobStartScope, executiongrant.ExecJobObserveScope, executiongrant.ExecJobCancelScope, executiongrant.ExecRetirementScope,
	executiongrant.FileStreamDiscoveryScope, executiongrant.FileStreamPrepareScope, executiongrant.FileStreamWriteScope, executiongrant.FileStreamCommitScope, executiongrant.FileStreamReadScope, executiongrant.FileStreamLookupScope, executiongrant.FileStreamReleaseScope,
	executiongrant.FileStreamWarmLookupScope, executiongrant.FileStreamWarmReleaseScope,
	executiongrant.DesktopDiscoveryScope, executiongrant.DesktopOpenScope, executiongrant.DesktopRenewScope,
	executiongrant.PreviewDiscoveryScope, executiongrant.PreviewOpenScope, executiongrant.PreviewRenewScope,
	executiongrant.SnapshotCreateScope, executiongrant.SnapshotDeleteScope, executiongrant.SnapshotExportBeginScope, executiongrant.SnapshotExportReadScope, executiongrant.SnapshotExportReleaseScope,
	executiongrant.PublicationRestoreBeginScope, executiongrant.PublicationRestoreWriteScope, executiongrant.PublicationRestoreSealScope, executiongrant.PublicationRestoreAbortScope,
	executiongrant.RebootPreparationScope, executiongrant.RebootPreparedRetirementScope, executiongrant.RebootRetirementScope, executiongrant.RebootCollectionScope,
	executiongrant.QualificationProvenanceAcceptScope,
	executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, executiongrant.OrdinaryResumeRecoveryRepairScope, executiongrant.OrdinaryResumeCleanupPrepareScope, executiongrant.OrdinaryResumeCleanupScope,
	executiongrant.OrdinaryResumeDisposalPrepareScope, executiongrant.OrdinaryResumeDisposalScope, executiongrant.OrdinaryResumeRecoveryPrepareScope, executiongrant.OrdinaryResumeRecoveryScope,
	executiongrant.CheckpointTransitionAmbiguousPrepareScope, executiongrant.CheckpointTransitionAmbiguousScope, executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope, executiongrant.CheckpointTransitionAmbiguousDisposalScope,
	executiongrant.CheckpointTransitionDisposalPrepareScope, executiongrant.CheckpointTransitionDisposalScope, executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope, executiongrant.CheckpointTransitionPredecessorDisposalScope,
	executiongrant.CheckpointTransitionOwnershipObservationScope, executiongrant.CheckpointTransitionCleanupScope, executiongrant.CheckpointTransitionCollectScope,
	executiongrant.CheckpointTransitionTerminalPrepareScope, executiongrant.CheckpointTransitionTerminalScope, executiongrant.CheckpointTransitionResumeScope, executiongrant.CheckpointTransitionPrepareScope,
	executiongrant.CheckpointDiscoveryScope, executiongrant.CheckpointSuspendScope, executiongrant.CheckpointResumeScope, executiongrant.CheckpointCollectScope, executiongrant.CheckpointCleanupScope,
	executiongrant.CheckpointRecoveryProbeScope, executiongrant.CheckpointResumeRefusalProbeScope, executiongrant.CheckpointSuspendRecoveryProbeScope, executiongrant.CheckpointDamageProbeScope, executiongrant.CheckpointDamageFenceScope, executiongrant.CheckpointDamageEvidenceScope, executiongrant.CheckpointCleanupInspectionScope, executiongrant.CheckpointDamageRecoveryScope, executiongrant.CheckpointSuspendAbortScope, executiongrant.CheckpointSuspendResidueDisposalScope, executiongrant.CheckpointAbortScope,
	executiongrant.CheckpointResumeDisposalScope, executiongrant.CheckpointResumeDisposalPrepareScope, executiongrant.CheckpointResumeRetirementScope, executiongrant.CheckpointResumeRetirementPrepareScope,
	executiongrant.CheckpointColdRecoveryScope, executiongrant.CheckpointColdDisposalScope, executiongrant.CheckpointColdLaunchRecoveryScope, executiongrant.CheckpointColdContainedRecoveryScope,
}

// sec15SignAny signs a valid grant of scope over the bound fields, if the
// scope can be signed without its own id fields.
func sec15SignAny(s *executiongrant.Signer, scope, hash, node, generation, operation string, now time.Time) (executiongrant.Grant, bool) {
	if g, e := s.SignCheckpoint(scope, hash, node, generation, operation, now, now.Add(20*time.Second)); e == nil {
		return g, true
	}
	if g, e := s.SignSnapshotExport(scope, hash, node, generation, operation, now); e == nil {
		return g, true
	}
	var g executiongrant.Grant
	var e error
	switch scope {
	case executiongrant.Scope:
		g, e = s.Sign(hash, node, generation, operation, now)
	case executiongrant.PublicationRestoreAbortScope:
		g, e = s.SignPublicationRestoreAbort(hash, node, generation, operation, now)
	case executiongrant.RebootPreparationScope:
		g, e = s.SignRebootPreparation(hash, node, generation, operation, now, now.Add(20*time.Second))
	default:
		return g, false
	}
	return g, e == nil
}

type sec15P4Route struct {
	name, scope                       string
	hash, node, generation, operation string
	signer                            *executiongrant.Signer
	// sign overrides sec15SignAny (warm file stream binds a request hash).
	sign    func(scope string, now time.Time) (executiongrant.Grant, bool)
	body    func(executiongrant.Grant) any
	handler func() *runtimeHandler
	post    func(*runtimeHandler, []byte) int
	calls   func() int
	// current: the route binds the current host generation.
	current bool
}

func sec15P4Post(path string) func(*runtimeHandler, []byte) int {
	return func(h *runtimeHandler, raw []byte) int {
		r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
}

func sec15P4Routes(t *testing.T) []sec15P4Route {
	t.Helper()
	noGeneration := func(context.Context) (hostruntime.GenerationObservation, error) {
		t.Error("historical route consulted the current generation")
		return hostruntime.GenerationObservation{}, nil
	}
	var out []sec15P4Route
	{
		s := sec15Signer(t)
		c := hostruntime.CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("c", 64), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), DiskOwnerOperationID: strings.Repeat("f", 32), ProfileSHA256: strings.Repeat("a", 64), Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: strings.Repeat("1", 32), ManifestSHA256: strings.Repeat("2", 64)}}}
		f := &checkpointCleanupFake{}
		out = append(out, sec15P4Route{name: "checkpoint-cleanup", scope: executiongrant.CheckpointCleanupScope, hash: c.SHA256(), node: c.NodeID, generation: c.NodeGenerationSHA256, operation: c.OperationID, signer: s,
			body: func(g executiongrant.Grant) any { return RuntimeCheckpointCleanupRequest{Command: c, Grant: g} },
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: s.PublicKey()}, generation: noGeneration}
			},
			post: sec15P4Post(checkpointPrefix + "cleanup"), calls: func() int { return f.calls }})
	}
	{
		s := sec15Signer(t)
		c, _ := helperCollectFixture()
		f := &checkpointCollectFake{}
		out = append(out, sec15P4Route{name: "checkpoint-collect", scope: executiongrant.CheckpointCollectScope, hash: c.SHA256(), node: c.NodeID, generation: c.NodeGenerationSHA256, operation: c.OperationID, signer: s,
			body: func(g executiongrant.Grant) any { return RuntimeCheckpointCollectRequest{Command: c, Grant: g} },
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: s.PublicKey()}, generation: noGeneration}
			},
			post: sec15P4Post(checkpointPrefix + "collect"), calls: func() int { return f.calls }})
	}
	{
		// CKP-105 follow-up S2: the suspend recovery probe is historical
		// authority over the suspend operation; a replayed suspend grant
		// (same operation) is one of the families refused below.
		s := sec15Signer(t)
		q := helperSuspendRecoveryProbe()
		src := q.Suspend.Source
		f := &suspendRecoveryObserverFake{}
		out = append(out, sec15P4Route{name: "checkpoint-suspend-recovery-probe", scope: executiongrant.CheckpointSuspendRecoveryProbeScope, hash: q.SHA256(), node: src.NodeID, generation: src.NodeGenerationSHA256, operation: src.SuspendOperationID, signer: s,
			body: func(g executiongrant.Grant) any { return RuntimeSuspendRecoveryProbeRequest{Probe: q, Grant: g} },
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}, generation: noGeneration}
			},
			post: sec15P4Post(checkpointPrefix + "suspend-recovery-probe"), calls: func() int { return f.calls }})
	}
	{
		// CKP-10 S1: the damage probe is historical authority over the
		// resume operation, like the refusal probe; a replayed refusal-probe
		// or resume grant (same operation) is one of the families refused.
		s := sec15Signer(t)
		q := helperDamageProbe()
		c := q.Resume
		f := &checkpointDamageObserverFake{}
		out = append(out, sec15P4Route{name: "checkpoint-damage-probe", scope: executiongrant.CheckpointDamageProbeScope, hash: q.SHA256(), node: c.Manifest.Source.NodeID, generation: c.Identity.NodeGenerationSHA256, operation: c.Identity.OperationID, signer: s,
			body: func(g executiongrant.Grant) any { return RuntimeCheckpointDamageProbeRequest{Probe: q, Grant: g} },
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: s.PublicKey()}, generation: noGeneration}
			},
			post: sec15P4Post(checkpointPrefix + "damage-probe"), calls: func() int { return f.calls }})
	}
	{
		// CKP-10 S2: the damage fence binds the fence operation and its
		// command digest; a damage-probe, refusal-probe, resume or abort
		// grant over the same resume is one of the families refused.
		s := sec15Signer(t)
		c := helperDamageFenceCommand()
		r := c.Resume()
		f := &checkpointDamageFencerFake{}
		out = append(out, sec15P4Route{name: "checkpoint-damage-fence", scope: executiongrant.CheckpointDamageFenceScope, hash: c.SHA256(), node: r.Manifest.Source.NodeID, generation: r.Identity.NodeGenerationSHA256, operation: c.OperationID, signer: s,
			body: func(g executiongrant.Grant) any { return RuntimeCheckpointDamageFenceRequest{Command: c, Grant: g} },
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: r.Manifest.Source.NodeID, PublicKey: s.PublicKey()}, generation: noGeneration}
			},
			post: sec15P4Post(checkpointPrefix + "damage-fence"), calls: func() int { return f.calls }})
	}
	{
		// CKP-105 follow-up S3: the suspend abort binds the abort operation
		// and, at the helper, the current host generation: a replay after a
		// reboot or a helper restart is refused before the manager.
		s := sec15Signer(t)
		c := helperSuspendAbortCommand()
		src := c.Suspend().Source
		f := &suspendAborterFake{}
		out = append(out, sec15P4Route{name: "checkpoint-suspend-abort", scope: executiongrant.CheckpointSuspendAbortScope, hash: c.SHA256(), node: src.NodeID, generation: src.NodeGenerationSHA256, operation: c.OperationID, signer: s, current: true,
			body: func(g executiongrant.Grant) any { return RuntimeSuspendAbortRequest{Command: c, Grant: g} },
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return runtimeObservation(), nil }}
			},
			post: sec15P4Post(checkpointPrefix + "suspend-abort"), calls: func() int { return f.calls }})
	}
	{
		// CKP-105 follow-up S5b: the R4 residue disposal binds the disposal
		// operation and is historical at the helper (the owner a helper
		// restart or a reboot lost is exactly R4).
		s := sec15Signer(t)
		c := helperSuspendDisposalCommand()
		src := c.Suspend().Source
		f := &suspendDisposerFake{}
		out = append(out, sec15P4Route{name: "checkpoint-suspend-residue-dispose", scope: executiongrant.CheckpointSuspendResidueDisposalScope, hash: c.SHA256(), node: src.NodeID, generation: src.NodeGenerationSHA256, operation: c.OperationID, signer: s,
			body: func(g executiongrant.Grant) any { return RuntimeSuspendResidueDisposalRequest{Command: c, Grant: g} },
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: s.PublicKey()}, generation: noGeneration}
			},
			post: sec15P4Post(checkpointPrefix + "suspend-residue-dispose"), calls: func() int { return f.calls }})
	}
	{
		s := sec15Signer(t)
		_, a := helperPrelaunchFixture()
		abort := hostruntime.CheckpointAbortResult{Version: 1, Command: a, FenceSHA256: a.FenceSHA256(), SourceExit: a.Refusal.SourceExit, OwnershipRevision: 1, CompletedAt: a.IssuedAt}
		cold := hostruntime.CheckpointColdRecoveryCommand{Version: 1, Abort: abort, Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), AssignmentEpoch: 1, MachineGeneration: a.Resume.Identity.MachineGeneration + 1, NodeGenerationSHA256: strings.Repeat("4", 64)}, IssuedAt: abort.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
		c := hostruntime.CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt}
		if !c.Valid() {
			t.Fatal("cold disposal fixture")
		}
		node := a.Resume.Manifest.Source.NodeID
		f := &coldDisposerFake{}
		out = append(out, sec15P4Route{name: "cold-disposal", scope: executiongrant.CheckpointColdDisposalScope, hash: c.SHA256(), node: node, generation: cold.Identity.NodeGenerationSHA256, operation: c.OperationID, signer: s,
			body: func(g executiongrant.Grant) any { return checkpointColdDisposalRequest{c, g} },
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: node, PublicKey: s.PublicKey()}, generation: noGeneration}
			},
			post: sec15P4Post(checkpointPrefix + "cold-disposal"), calls: func() int { return f.calls }})
	}
	{
		s := sec15Signer(t)
		command, _ := publicationImportFixture(t)
		spec, e := command.PublicationRestoreSpec()
		if e != nil {
			t.Fatal(e)
		}
		abort := hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: strings.Repeat("4", 32), RequestedAt: time.Now().UTC().Add(-time.Second)}
		f := &publicationAbortFake{}
		out = append(out, sec15P4Route{name: "publication-restore-abort", scope: executiongrant.PublicationRestoreAbortScope, hash: abort.SHA256(), node: command.NodeID, generation: command.NodeGeneration, operation: abort.AbortOperationID, signer: s,
			body: func(g executiongrant.Grant) any {
				return RuntimePublicationRestoreAbortRequest{Command: command, Abort: abort, Grant: g}
			},
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: command.NodeID, PublicKey: s.PublicKey()}, generation: noGeneration}
			},
			post: sec15P4Post(publicationRestorePrefix + "abort"), calls: func() int { return int(f.aborts.Load()) }})
	}
	{
		s := sec15Signer(t)
		now := time.Now().UTC()
		c := hostruntime.QualificationProvenanceAcceptance{Version: 1, NodeID: "node", ChallengeID: strings.Repeat("a", 32), Epoch: 1, GenerationSHA256: strings.Repeat("b", 64), ReceiptSHA256: strings.Repeat("c", 64), ProvenanceSHA256: strings.Repeat("d", 64), AcceptedAt: now.Add(-time.Minute), ValidUntil: now.Add(14 * time.Minute)}
		f := &provenanceRuntimeFake{}
		out = append(out, sec15P4Route{name: "qualification-provenance", scope: executiongrant.QualificationProvenanceAcceptScope, hash: c.SHA256(), node: c.NodeID, generation: c.GenerationSHA256, operation: c.ChallengeID, signer: s,
			body: func(g executiongrant.Grant) any {
				return QualificationProvenanceRequest{Operation: "accept", Acceptance: &c, Grant: &g}
			},
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: s.PublicKey()}}
			},
			post: sec15P4Post(qualificationProvenancePath), calls: func() int { return f.calls }})
	}
	for _, op := range []string{"release", "lookup"} {
		c, s := fileStreamHelperFixture(t)
		target := c.Runtime
		target.MachineGeneration++
		target.AssignmentID = strings.Repeat("4", 32)
		target.StartOperationID = strings.Repeat("5", 32)
		target.StartCommandSHA256 = strings.Repeat("6", 64)
		w := guestfilestream.WarmCleanup{Version: 1, Command: c, Target: target, Chain: []guestfilestream.WarmCleanupHop{{Source: c.Runtime, Target: target, CheckpointID: strings.Repeat("7", 32), ManifestSHA256: strings.Repeat("8", 64)}}}
		scope := warmCleanupScope(op)
		f := &warmFake{}
		out = append(out, sec15P4Route{name: "warm-file-stream-" + op, scope: scope, node: target.NodeID, generation: target.NodeGenerationSHA256, operation: target.StartOperationID, signer: s,
			sign: func(other string, now time.Time) (executiongrant.Grant, bool) {
				if other == executiongrant.FileStreamWarmLookupScope || other == executiongrant.FileStreamWarmReleaseScope {
					g, e := s.SignFileStreamWarm(other, w, now, now.Add(20*time.Second))
					return g, e == nil
				}
				// Another family over the request hash of this route's scope.
				until := now.Add(20 * time.Second)
				hash, e := executiongrant.FileStreamWarmRequestSHA256(scope, w, until)
				if e != nil {
					t.Fatal(e)
				}
				return sec15SignAny(s, other, hash, target.NodeID, target.NodeGenerationSHA256, target.StartOperationID, now)
			},
			body: func(g executiongrant.Grant) any { return FileStreamWarmCleanupRequest{op, w, g} },
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: s.PublicKey()}, generation: noGeneration}
			},
			post: sec15P4Post(fileStreamWarmPath), calls: func() int { return f.calls }})
	}
	{
		s := sec15Signer(t)
		c := exportTransportCommand()
		source := &publicationWireSource{command: c, root: []byte("root"), data: []byte("data")}
		out = append(out, sec15P4Route{name: "snapshot-export-read", scope: executiongrant.SnapshotExportReadScope, hash: c.SHA256(), node: c.NodeID, generation: c.NodeGenerationSHA256, operation: c.OperationID, signer: s, current: true,
			body: func(g executiongrant.Grant) any {
				return RuntimeSnapshotExportReadRequest{Command: c, Grant: g, Role: "root"}
			},
			handler: func() *runtimeHandler {
				return &runtimeHandler{manager: source, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: s.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return runtimeObservation(), nil }}
			},
			post: func(h *runtimeHandler, raw []byte) int {
				r := httptest.NewRequest("POST", snapshotExportPrefix+"read", bytes.NewReader(raw))
				r.Header.Set("Content-Type", "application/json")
				w := &exportDeadlineRecorder{httptest.NewRecorder()}
				h.ServeHTTP(w, r)
				return w.Code
			},
			calls: func() int { return int(source.reads.Load()) }})
	}
	return out
}

// sec15P4StrictBodies returns raw decoded and encoded again (accepted) and the
// variants a strict decoder must refuse.
func sec15P4StrictBodies(t *testing.T, raw []byte) (roundTrip []byte, refused map[string][]byte) {
	t.Helper()
	decode := func() map[string]any {
		var m map[string]any
		if e := json.Unmarshal(raw, &m); e != nil {
			t.Fatal(e)
		}
		return m
	}
	encode := func(m map[string]any) []byte {
		out, e := json.Marshal(m)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	grant := func(m map[string]any) map[string]any {
		g, ok := m["grant"].(map[string]any)
		if !ok {
			t.Fatal("request has no grant object")
		}
		return g
	}
	refused = map[string][]byte{}
	m := decode()
	m["sec15_unknown"] = true
	refused["unknown request field"] = encode(m)
	m = decode()
	grant(m)["sec15_unknown"] = true
	refused["unknown grant field"] = encode(m)
	m = decode()
	payload, ok := grant(m)["payload"].(map[string]any)
	if !ok {
		t.Fatal("grant has no payload")
	}
	payload["nonce"] = strings.Repeat("0", 32)
	refused["unknown signed payload field"] = encode(m)
	refused["second JSON value"] = append(append([]byte(nil), raw...), []byte("{}")...)
	return encode(decode()), refused
}

func TestSEC15Part4HelperRoutesBindExactlyTheirFamily(t *testing.T) {
	routes := sec15P4Routes(t)
	if len(routes) != 13 {
		t.Fatal("routes", len(routes))
	}
	for _, r := range routes {
		t.Run(r.name, func(t *testing.T) {
			sign := r.sign
			if sign == nil {
				sign = func(scope string, now time.Time) (executiongrant.Grant, bool) {
					return sec15SignAny(r.signer, scope, r.hash, r.node, r.generation, r.operation, now)
				}
			}
			marshal := func(g executiongrant.Grant) []byte {
				raw, e := json.Marshal(r.body(g))
				if e != nil {
					t.Fatal(e)
				}
				return raw
			}
			now := time.Now().UTC()
			own, ok := sign(r.scope, now)
			if !ok {
				t.Fatal("own grant")
			}
			raw := marshal(own)
			// Accepted, and the identical replay reaches the manager again.
			for i := 1; i <= 2; i++ {
				if code := r.post(r.handler(), raw); code != http.StatusOK || r.calls() != i {
					t.Fatalf("own grant %d: %d calls=%d", i, code, r.calls())
				}
			}
			calls := r.calls()
			signed := 0
			for _, scope := range sec15P4Scopes {
				if scope == r.scope {
					continue
				}
				g, ok := sign(scope, now)
				if !ok {
					continue
				}
				signed++
				if code := r.post(r.handler(), marshal(g)); code == http.StatusOK || r.calls() != calls {
					t.Fatalf("%s grant accepted: %d calls=%d", scope, code, r.calls())
				}
			}
			if signed < 45 {
				t.Fatal("cross-family grants signed", signed)
			}
			roundTrip, refused := sec15P4StrictBodies(t, raw)
			if code := r.post(r.handler(), roundTrip); code != http.StatusOK || r.calls() != calls+1 {
				t.Fatalf("re-encoded body: %d calls=%d", code, r.calls())
			}
			calls = r.calls()
			for name, body := range refused {
				if code := r.post(r.handler(), body); code == http.StatusOK || r.calls() != calls {
					t.Fatalf("%s accepted: %d calls=%d", name, code, r.calls())
				}
			}
			expired, ok := sign(r.scope, now.Add(-2*time.Minute))
			if !ok {
				t.Fatal("expired grant")
			}
			if code := r.post(r.handler(), marshal(expired)); code == http.StatusOK || r.calls() != calls {
				t.Fatalf("expired grant accepted: %d calls=%d", code, r.calls())
			}
			if r.current {
				h := r.handler()
				h.generation = func(context.Context) (hostruntime.GenerationObservation, error) { return rebootedObservation(t), nil }
				if code := r.post(h, raw); code == http.StatusOK || r.calls() != calls {
					t.Fatalf("replay after a reboot accepted: %d calls=%d", code, r.calls())
				}
			}
		})
	}
}
