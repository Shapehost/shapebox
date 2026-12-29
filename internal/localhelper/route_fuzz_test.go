package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// helperRoute is one helper socket route whose JSON body the node agent
// supplies: the bound its handler puts on the body (http.MaxBytesReader) and
// the request type it decodes strictly. serve is set for the routes served
// outside runtimeHandler.
type helperRoute struct {
	path  string
	limit int64
	in    func() any
	serve func(*runtimeHandler, http.ResponseWriter, *http.Request)
}

func newOf[T any]() func() any { return func() any { return new(T) } }

type operationBody struct {
	OperationID string `json:"operation_id"`
}

// helperRoutes lists every helper route that decodes a node-agent JSON body
// with MaxBytesReader and a strict decoder. Not listed: the publication
// restore write framing (FuzzPublicationRestoreWrite) and the routes without a
// body.
func helperRoutes() []helperRoute {
	const (
		kib       = 1 << 10
		ckp       = checkpointPrefix
		rt        = "/v1/linux-runtime/"
		envelope  = 64 * kib
		transient = 128 * kib
	)
	var routes []helperRoute
	add := func(limit int64, in func() any, paths ...string) {
		for _, p := range paths {
			routes = append(routes, helperRoute{path: p, limit: limit, in: in})
		}
	}
	// Generic runtime routes.
	add(envelope, newOf[RuntimeStartRequest](), rt+"start")
	add(envelope, newOf[operationBody](), rt+"inspect", rt+"stop", rt+"lookup")
	add(envelope, newOf[RuntimeExecRequest](), rt+"exec")
	add(envelope, newOf[RuntimeExecJobRequest](), rt+"exec-job")
	add(128*kib, newOf[RuntimeExecRetirementRequest](), rt+"exec-retirement")
	add(envelope, newOf[RuntimeFileRequest](), rt+"file")
	add(envelope, newOf[RuntimePTYRequest](), rt+"pty")
	add(envelope, newOf[RuntimePTYDiscoveryRequest](), rt+"pty-discovery")
	add(envelope, newOf[RuntimeStopRequest](), rt+"authorized-stop")
	add(envelope, newOf[RuntimeDeleteRequest](), rt+"delete", rt+"retained-stopped", rt+"retained-delete")
	add(envelope, newOf[RuntimeSnapshotRequest](), rt+"snapshot")
	add(envelope, newOf[hostruntime.SnapshotCommand](), rt+"snapshot-lookup")
	add(envelope, newOf[hostruntime.ExportCommand](), snapshotExportPrefix+"lookup")
	add(envelope, newOf[RuntimeSnapshotExportRequest](), snapshotExportPrefix+"begin")
	add(envelope, newOf[RuntimeSnapshotExportReleaseRequest](), snapshotExportPrefix+"release")
	add(envelope, newOf[RuntimeSnapshotExportReadRequest](), snapshotExportPrefix+"read")
	add(envelope, newOf[struct {
		Command machines.Command `json:"command"`
	}](), publicationRestorePrefix+"lookup")
	add(envelope, newOf[RuntimePublicationRestoreRequest](), publicationRestorePrefix+"begin", publicationRestorePrefix+"seal")
	add(envelope, newOf[RuntimePublicationRestoreAbortRequest](), publicationRestorePrefix+"abort")
	add(envelope, newOf[struct {
		Command machines.Command                   `json:"command"`
		Abort   hostruntime.PublicationImportAbort `json:"abort"`
	}](), publicationRestorePrefix+"abort-lookup")
	// Guest bridges.
	add(16*kib, newOf[desktopRequest](), desktopPrefix+"discover", desktopPrefix+"open", desktopPrefix+"renew")
	add(16*kib, newOf[previewRequest](), previewPrefix+"discover", previewPrefix+"open", previewPrefix+"renew")
	add(16*kib, newOf[fileStreamRequest](), fileStreamPrefix+"discover", fileStreamPrefix+"control", fileStreamPrefix+"renew", fileStreamPrefix+"open")
	add(72*kib, newOf[FileStreamWarmCleanupRequest](), fileStreamWarmPath)
	add(72*kib, newOf[QualificationProvenanceRequest](), qualificationProvenancePath)
	add(64*kib, newOf[hostruntime.TransitionEvidenceRequest](), transitionEvidencePath)
	// Reboot recovery, served with a policy that holds no state directory;
	// the fuzz generation observation fails, so a valid execution stops
	// before authorization and before any host state is opened. The
	// preparation manager is the zero value: it refuses a preparation before
	// starting its worker (no observer) and a commit for want of an active
	// session, the same answer for every input.
	add(hostruntime.MaxRebootAuthorityBytes, newOf[hostruntime.RebootRetirementExecution](), rebootRetirementPath, rebootPreparePath)
	add(hostruntime.MaxRebootAuthorityBytes, newOf[hostruntime.RebootCollectionExecution](), rebootCollectionPath)
	add(hostruntime.MaxRebootAuthorityBytes, newOf[hostruntime.RebootPreparedCommit](), rebootCommitPath)
	// Checkpoint lifecycle.
	add(256*kib, newOf[hostruntime.CheckpointCleanupCommand](), ckp+"cleanup-lookup")
	add(256*kib, newOf[RuntimeCheckpointCleanupRequest](), ckp+"cleanup")
	add(256*kib, newOf[hostruntime.CheckpointCollectCommand](), ckp+"collect-lookup")
	add(256*kib, newOf[RuntimeCheckpointCollectRequest](), ckp+"collect")
	add(transient, newOf[checkpointColdRequest](), ckp+"cold", ckp+"cold-lookup")
	add(transient, newOf[checkpointColdContainedRecoveryRequest](), ckp+"cold-contained-recovery", ckp+"cold-contained-recovery-lookup")
	add(transient, newOf[checkpointColdDisposalRequest](), ckp+"cold-disposal", ckp+"cold-disposal-lookup")
	add(transient, newOf[checkpointColdLaunchRecoveryRequest](), ckp+"cold-launch-recovery", ckp+"cold-launch-recovery-lookup")
	add(transient, newOf[checkpointRefusalRequest](), ckp+"refusal-probe")
	add(transient, newOf[checkpointAbortRequest](), ckp+"abort", ckp+"abort-lookup")
	add(envelope, newOf[RuntimeCheckpointRecoveryRequest](), ckp+"recovery-probe")
	add(envelope, newOf[RuntimeSuspendRecoveryProbeRequest](), ckp+"suspend-recovery-probe")
	add(envelope, newOf[hostruntime.DamageStartupRef](), ckp+"damage-startup-lookup")
	add(envelope, newOf[hostruntime.CheckpointDamageRecoveryResult](), ckp+"damage-startup-manage")
	add(envelope, newOf[hostruntime.CheckpointDamageRecoveryCommand](), damagePath)
	add(transient, newOf[damageStopRequest](), ckp+"damage-stop")
	add(transient, newOf[RuntimeCheckpointDamageProbeRequest](), ckp+"damage-probe")
	add(512*kib, newOf[RuntimeCheckpointDamageFenceRequest](), ckp+"damage-fence")
	add(512*kib, newOf[checkpointDamageFenceLookupRequest](), ckp+"damage-fence-lookup")
	add(transient, newOf[RuntimeSuspendAbortRequest](), ckp+"suspend-abort", ckp+"suspend-abort-lookup")
	add(transient, newOf[RuntimeSuspendResidueDisposalRequest](), ckp+"suspend-residue-dispose", ckp+"suspend-residue-dispose-lookup")
	add(transient, newOf[checkpointResumeDisposalLookupRequest](), ckp+"resume-disposal-lookup")
	add(transient, newOf[checkpointResumeDisposalPrepareRequest](), ckp+"resume-disposal-prepare")
	add(transient, newOf[checkpointResumeDisposalExecuteRequest](), ckp+"resume-disposal")
	add(transient, newOf[checkpointResumeRetirementLookupRequest](), ckp+"resume-retirement-lookup", ckp+"resume-retirement-refusal-lookup")
	add(transient, newOf[checkpointResumeRetirementPrepareRequest](), ckp+"resume-retirement-prepare")
	add(transient, newOf[checkpointResumeRetirementExecuteRequest](), ckp+"resume-retirement")
	add(transient, newOf[checkpointTransitionAmbiguousLookupRequest](), ckp+"transition-ambiguous-lookup")
	add(transient, newOf[checkpointTransitionAmbiguousPrepareRequest](), ckp+"transition-ambiguous-prepare")
	add(transient, newOf[checkpointTransitionAmbiguousExecuteRequest](), ckp+"transition-ambiguous")
	add(transient, newOf[checkpointTransitionAmbiguousDisposalLookupRequest](), ckp+"transition-ambiguous-disposal-lookup")
	add(transient, newOf[checkpointTransitionAmbiguousDisposalPrepareRequest](), ckp+"transition-ambiguous-disposal-prepare")
	add(transient, newOf[checkpointTransitionAmbiguousDisposalExecuteRequest](), ckp+"transition-ambiguous-disposal")
	add(transient, newOf[checkpointTransitionDisposalLookupRequest](), ckp+"transition-disposal-lookup")
	add(transient, newOf[checkpointTransitionDisposalPrepareRequest](), ckp+"transition-disposal-prepare")
	add(transient, newOf[checkpointTransitionDisposalExecuteRequest](), ckp+"transition-disposal")
	add(transient, newOf[checkpointTransitionPredecessorDisposalLookupRequest](), ckp+"transition-predecessor-disposal-lookup")
	add(transient, newOf[checkpointTransitionPredecessorDisposalPrepareRequest](), ckp+"transition-predecessor-disposal-prepare")
	add(transient, newOf[checkpointTransitionPredecessorDisposalExecuteRequest](), ckp+"transition-predecessor-disposal")
	add(transient, newOf[checkpointTransitionTerminalLookupRequest](), ckp+"transition-terminal-lookup")
	add(transient, newOf[checkpointTransitionTerminalPrepareRequest](), ckp+"transition-terminal-prepare")
	add(transient, newOf[checkpointTransitionTerminalExecuteRequest](), ckp+"transition-terminal")
	add(512*kib, newOf[hostruntime.TransitionCleanupCommand](), ckp+"transition-cleanup-lookup")
	add(512*kib, newOf[TransitionCleanupRequest](), ckp+"transition-cleanup")
	add(512*kib, newOf[hostruntime.TransitionCollectCommand](), ckp+"transition-collect-lookup")
	add(512*kib, newOf[TransitionCollectRequest](), ckp+"transition-collect")
	add(transient, newOf[TransitionOwnershipObservationRequest](), ckp+"transition-ownership-observation")
	add(transient, newOf[hostruntime.TransitionResumeCommand](), ckp+"transition-resume-lookup")
	add(transient, newOf[transitionResumePrepareRequest](), ckp+"transition-resume-prepare")
	add(transient, newOf[hostruntime.TransitionExecutionAuthorization](), ckp+"transition-resume")
	add(1<<20, newOf[ordinaryResumeCleanupLookupRequest](), ckp+"ordinary-resume-cleanup-lookup", ckp+"ordinary-resume-cleanup-progress")
	add(1<<20, newOf[ordinaryResumeCleanupPrepareRequest](), ckp+"ordinary-resume-cleanup-prepare")
	add(1<<20, newOf[ordinaryResumeCleanupExecuteRequest](), ckp+"ordinary-resume-cleanup")
	add(transient, newOf[ordinaryResumeDisposalLookupRequest](), ckp+"ordinary-resume-disposal-lookup", ckp+"ordinary-resume-disposal-progress")
	add(transient, newOf[ordinaryResumeDisposalPrepareRequest](), ckp+"ordinary-resume-disposal-prepare")
	add(transient, newOf[ordinaryResumeDisposalExecuteRequest](), ckp+"ordinary-resume-disposal")
	add(transient, newOf[ordinaryResumeRecoveryLookupRequest](), ckp+"ordinary-resume-recovery-lookup")
	add(transient, newOf[ordinaryResumeRecoveryPrepareRequest](), ckp+"ordinary-resume-recovery-prepare")
	add(transient, newOf[ordinaryResumeRecoveryExecuteRequest](), ckp+"ordinary-resume-recovery")
	add(transient, newOf[ordinaryResumeRecoveryRepairLookupRequest](), ckp+"ordinary-resume-recovery-repair-lookup")
	add(transient, newOf[ordinaryResumeRecoveryRepairPrepareRequest](), ckp+"ordinary-resume-recovery-repair-prepare")
	add(transient, newOf[ordinaryResumeRecoveryRepairExecuteRequest](), ckp+"ordinary-resume-recovery-repair")
	// Smoke-socket and operator-socket routes served outside runtimeHandler.
	// Their operations record the call on the handler's manager, so the grant
	// property covers them too (designUngranted).
	reach := func(h *runtimeHandler, name string) { h.manager.(*fuzzRuntime).reached(name) }
	routes = append(routes,
		helperRoute{path: "/v1/linux-smoke/fence", limit: 1 * kib, in: newOf[operationBody](), serve: func(h *runtimeHandler, w http.ResponseWriter, r *http.Request) {
			serveFence(w, r, func(context.Context, string) (hostruntime.FenceReceipt, error) {
				reach(h, "FenceQualification")
				return hostruntime.FenceReceipt{}, errFuzzRuntime
			})
		}},
		helperRoute{path: "/v1/linux-smoke", limit: 1 * kib, in: newOf[operationBody](), serve: func(h *runtimeHandler, w http.ResponseWriter, r *http.Request) {
			serveSmoke(w, r, func(context.Context, string) (hostruntime.Receipt, error) {
				reach(h, "RunQualification")
				return hostruntime.Receipt{}, errFuzzRuntime
			})
		}},
		helperRoute{path: "/v1/operator/runtime-recover", limit: 4 * kib, in: newOf[hostruntime.RecoveryRequest](), serve: func(h *runtimeHandler, w http.ResponseWriter, r *http.Request) {
			serveOperatorRecovery(w, r, operatorRecoveryFunc(func(context.Context, hostruntime.RecoveryRequest) (hostruntime.RecoveryReceipt, error) {
				reach(h, "RecoverStopped")
				return hostruntime.RecoveryReceipt{}, errFuzzRuntime
			}))
		}},
		helperRoute{path: OperatorFileStreamRepairPath, limit: 4 * kib, in: newOf[hostruntime.FileStreamRepairRequest](), serve: func(h *runtimeHandler, w http.ResponseWriter, r *http.Request) {
			serveOperatorFileStreamRepair(w, r, operatorFileStreamRepairFunc(func(context.Context, hostruntime.FileStreamRepairRequest) (guestfilestream.RepairReport, error) {
				reach(h, "FileStreamRepair")
				return guestfilestream.RepairReport{}, errFuzzRuntime
			}))
		}},
	)
	return routes
}

type operatorFileStreamRepairFunc func(context.Context, hostruntime.FileStreamRepairRequest) (guestfilestream.RepairReport, error)

func (f operatorFileStreamRepairFunc) FileStreamRepair(ctx context.Context, q hostruntime.FileStreamRepairRequest) (guestfilestream.RepairReport, error) {
	return f(ctx, q)
}

type operatorRecoveryFunc func(context.Context, hostruntime.RecoveryRequest) (hostruntime.RecoveryReceipt, error)

func (f operatorRecoveryFunc) RecoverStopped(ctx context.Context, q hostruntime.RecoveryRequest) (hostruntime.RecoveryReceipt, error) {
	return f(ctx, q)
}

// A2 (SEC-76) accepts plain Stop as a local helper-socket capability.
// Keep the route and method paired. The controller's authorized-stop
// still requires a grant. Qualification uses the root-controlled profile,
// and recovery and file repair use the separate root-only operator socket.
var designUngranted = map[string]string{
	"/v1/linux-runtime/stop":       "Stop",
	"/v1/linux-smoke":              "RunQualification",
	"/v1/linux-smoke/fence":        "FenceQualification",
	"/v1/operator/runtime-recover": "RecoverStopped",
	OperatorFileStreamRepairPath:   "FileStreamRepair",
}

// ungrantedCall lists the manager methods a route may reach without a valid
// execution grant: read-only lookups and inspections, the transition evidence
// assembly, which only reads host state for the CP to sign, and the exact pairs in designUngranted.
func ungrantedCall(path, name string) bool {
	allowed, ok := designUngranted[path]
	return (ok && allowed == name) || strings.HasPrefix(name, "Lookup") || strings.HasPrefix(name, "Inspect") || name == "AssembleTransitionEvidence"
}

func TestOperatorStopGrantBoundary(t *testing.T) {
	const plain = "/v1/linux-runtime/stop"
	if !ungrantedCall(plain, "Stop") {
		t.Fatal("missing local operator capability")
	}
	for _, pair := range [][2]string{
		{plain, "StopAuthorized"},
		{"/v1/linux-runtime/authorized-stop", "Stop"},
		{"/v1/linux-runtime/authorized-stop", "StopAuthorized"},
		{plain, "Start"},
		{"/unlisted", ""},
	} {
		if ungrantedCall(pair[0], pair[1]) {
			t.Errorf("unexpected grant exemption for %v", pair)
		}
	}
}

// endlessSpaces makes a body longer than any bound: a valid JSON value
// followed by unbounded whitespace, or a value whose string never ends.
type endlessSpaces struct{}

func (endlessSpaces) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, e := c.r.Read(p)
	c.n += int64(n)
	return n, e
}

type helperRouteResult struct {
	status int
	body   string
	read   int64
	alloc  uint64
	calls  []string
}

func fuzzHelperHandler(fake *fuzzRuntime, trust RuntimeTrust) *runtimeHandler {
	return &runtimeHandler{
		manager:        fake,
		trust:          trust,
		rebootRecovery: &hostruntime.RebootRecoveryPolicy{NodeID: trust.NodeID, PublicKey: trust.PublicKey},
		// The zero manager never starts a worker (see helperRoutes).
		rebootPreparations: &hostruntime.RebootPreparationManager{},
		generation: func(context.Context) (hostruntime.GenerationObservation, error) {
			return hostruntime.GenerationObservation{}, errFuzzRuntime
		},
		transitionPolicy: func(context.Context, string) (string, error) { return "", errFuzzRuntime },
	}
}

func serveHelperRoute(rt helperRoute, trust RuntimeTrust, body []byte, endless bool) helperRouteResult {
	fake := &fuzzRuntime{}
	h := fuzzHelperHandler(fake, trust)
	var src io.Reader = bytes.NewReader(body)
	if endless {
		src = io.MultiReader(src, endlessSpaces{})
	}
	counter := &countingReader{r: src}
	r := httptest.NewRequest(http.MethodPost, rt.path, counter)
	r.Header.Set("Content-Type", "application/json")
	r.ContentLength = int64(len(body))
	if endless {
		r.ContentLength = -1
	}
	w := deadlineRecorder{httptest.NewRecorder()}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if rt.serve != nil {
		rt.serve(h, w, r)
	} else {
		h.ServeHTTP(w, r)
	}
	runtime.ReadMemStats(&after)
	return helperRouteResult{status: w.Code, body: w.Body.String(), read: counter.n, alloc: after.TotalAlloc - before.TotalAlloc, calls: fake.calls}
}

func strictDecode(body []byte, dst any) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil && d.Decode(new(any)) == io.EOF
}

// helperSeeds returns, for one route, the zero request (every member name the
// strict decoder accepts), the request filled with fixture values, and the
// route's valid request from helperRouteRequests, if it has one.
func helperSeeds(rt helperRoute, requests map[string]any) [][]byte {
	zero, _ := json.Marshal(rt.in())
	seeds := [][]byte{zero}
	if _, ok := rt.in().(*operationBody); ok {
		seeds = append(seeds, []byte(`{"operation_id":"`+strings.Repeat("0a", 16)+`"}`))
	}
	if _, ok := rt.in().(*hostruntime.RecoveryRequest); ok {
		seeds = append(seeds, []byte(`{"operation_id":"`+strings.Repeat("0a", 16)+`","command_sha256":"`+strings.Repeat("ab", 32)+`","recovery_id":"`+strings.Repeat("0b", 16)+`"}`))
	}
	if _, ok := rt.in().(*hostruntime.FileStreamRepairRequest); ok {
		seeds = append(seeds, []byte(`{"operation_id":"`+strings.Repeat("0a", 16)+`","command_sha256":"`+strings.Repeat("ab", 32)+`","repair":{"version":1}}`))
		seeds = append(seeds, []byte(`{"operation_id":"`+strings.Repeat("0a", 16)+`","command_sha256":"`+strings.Repeat("ab", 32)+`","repair":{"version":1,"repair_id":"`+strings.Repeat("0c", 16)+`","target":{"transfer_id":"`+strings.Repeat("0d", 16)+`","entry":"stray","kind":"unknown_entry"},"dry_run":true}}`))
	}
	if v := rt.in(); transitiontest.FillSeed(v) {
		if raw, e := json.Marshal(v); e == nil && int64(len(raw)) <= rt.limit {
			seeds = append(seeds, raw)
		}
	}
	if q, ok := requests[rt.path]; ok {
		if raw, e := json.Marshal(q); e == nil {
			seeds = append(seeds, raw)
		}
	}
	return seeds
}

// grantCarrying reports whether the route's request carries an execution
// grant. Such a route must check the grant before it calls the manager at all,
// even for a lookup or inspection: no input can carry a valid grant, so any
// call it makes is one the CP did not authorize. Lookup and progress routes
// that share a request type with their mutating route take no grant by design.
func grantCarrying(rt helperRoute) bool {
	if strings.HasSuffix(rt.path, "lookup") || strings.HasSuffix(rt.path, "-progress") {
		return false
	}
	t := reflect.TypeOf(rt.in()).Elem()
	if t.Kind() != reflect.Struct {
		return false
	}
	for i := 0; i < t.NumField(); i++ {
		if t.Field(i).Type == reflect.TypeOf(executiongrant.Grant{}) {
			return true
		}
	}
	return false
}

func fuzzHelperTrust(tb testing.TB) RuntimeTrust {
	resume, _ := transitiontest.Resume()
	// A key nothing in the corpus is signed with: no input can carry a valid
	// grant, so every manager call a route makes is one without authority.
	key, e := executiongrant.GenerateKey()
	if e != nil {
		tb.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		tb.Fatal(e)
	}
	return RuntimeTrust{NodeID: resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}
}

// sameRefusal lists the routes whose handler gives a body it cannot decode
// and a grant it cannot verify the same answer, so no seed can show by the
// answer that it decoded. transition-resume checks both in one
// TransitionExecutionAuthorization.ValidAt. For these, a seed counts as
// decoded when the request without its grant is valid.
var sameRefusal = map[string]func(any) bool{
	checkpointPrefix + "transition-resume": func(v any) bool {
		return v.(*hostruntime.TransitionExecutionAuthorization).Execution.Valid()
	},
}

// decodeRefusal is the route's answer to a body its strict decoder refuses
// (a JSON array where an object is expected).
func decodeRefusal(rt helperRoute, trust RuntimeTrust) helperRouteResult {
	return serveHelperRoute(rt, trust, []byte(`[]`), false)
}

// checkHelperRoute asserts the properties every helper route must keep,
// whatever body the node agent sends.
func checkHelperRoute(t *testing.T, rt helperRoute, trust RuntimeTrust, body []byte, endless bool, got helperRouteResult) {
	t.Helper()
	// The bound holds while reading: at most one byte past the limit is read.
	if got.read > rt.limit+1 {
		t.Fatalf("%s read %d bytes, limit %d", rt.path, got.read, rt.limit)
	}
	// Bounded allocation: the decoder buffers at most the bounded body.
	if bound := uint64(8*rt.limit + 4<<20); got.alloc > bound {
		t.Fatalf("%s allocated %d bytes for a %d-byte bound", rt.path, got.alloc, rt.limit)
	}
	// No success without a valid grant (none can exist), and every refusal
	// carries a message.
	if got.status < 400 || got.status > 599 || strings.TrimSpace(got.body) == "" {
		t.Fatalf("%s answered %d %q", rt.path, got.status, got.body)
	}
	for _, name := range got.calls {
		if !ungrantedCall(rt.path, name) {
			t.Fatalf("%s reached %s without a valid grant", rt.path, name)
		}
	}
	if grantCarrying(rt) && len(got.calls) != 0 {
		t.Fatalf("%s reached %v before refusing its grant", rt.path, got.calls)
	}
	var v any = rt.in()
	accepted := !endless && int64(len(body)) <= rt.limit && strictDecode(body, v)
	if !accepted {
		// A body the route's strict decoder refuses never reaches the
		// manager, and an unbounded one is refused as a bad request.
		if len(got.calls) != 0 {
			t.Fatalf("%s reached %v with a refused body", rt.path, got.calls)
		}
		if endless && got.status != 400 && got.status != 403 {
			t.Fatalf("%s answered %d to an unbounded body", rt.path, got.status)
		}
		return
	}
	// decode -> encode -> decode is stable.
	first, e := json.Marshal(v)
	if e != nil {
		t.Fatalf("%s: accepted value does not encode: %v", rt.path, e)
	}
	again := rt.in()
	if !strictDecode(first, again) {
		t.Fatalf("%s: re-encoded value refused: %s", rt.path, first)
	}
	if second, _ := json.Marshal(again); !bytes.Equal(first, second) {
		t.Fatalf("%s: encoding not stable:\n%s\n%s", rt.path, first, second)
	}
	// Strictness: an unknown member and a trailing value are refused.
	trimmed := bytes.TrimRight(body, " \t\r\n")
	if len(trimmed) > 2 && trimmed[len(trimmed)-1] == '}' {
		extended := append(append([]byte{}, trimmed[:len(trimmed)-1]...), []byte(`,"fuzz_unknown_member":1}`)...)
		if strictDecode(extended, rt.in()) {
			t.Fatalf("%s: unknown member accepted", rt.path)
		}
		// The handler itself is strict: a body it decodes (an answer other
		// than its decode refusal) gets the decode refusal once it carries an
		// unknown member.
		if refused := decodeRefusal(rt, trust); got.status != refused.status || got.body != refused.body {
			if ext := serveHelperRoute(rt, trust, extended, false); ext.status != refused.status || ext.body != refused.body || len(ext.calls) != 0 {
				t.Fatalf("%s: handler answered %d %q (calls %v) to an unknown member, want its decode refusal %d %q", rt.path, ext.status, ext.body, ext.calls, refused.status, refused.body)
			}
		}
	}
	if strictDecode(append(append([]byte{}, body...), []byte(" {}")...), rt.in()) {
		t.Fatalf("%s: trailing value accepted", rt.path)
	}
}

// TestHelperRouteBodyBounds pins the table to the handlers: every route reads
// exactly one byte past its bound from an unbounded body, then refuses it
// without calling the manager; and every fixture seed decodes into the
// route's request type.
func TestHelperRouteBodyBounds(t *testing.T) {
	trust := fuzzHelperTrust(t)
	requests := helperRouteRequests(t, trust.NodeID)
	seen, exercised, deep := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, rt := range helperRoutes() {
		if seen[rt.path] {
			t.Fatalf("duplicate route %s", rt.path)
		}
		seen[rt.path] = true
		got := serveHelperRoute(rt, trust, nil, true)
		if got.read != rt.limit+1 || len(got.calls) != 0 || (got.status != 400 && got.status != 403) {
			t.Errorf("%s: unbounded body read %d (limit %d), status %d %q, calls %v", rt.path, got.read, rt.limit, got.status, got.body, got.calls)
		}
		for _, seed := range helperSeeds(rt, requests) {
			if !strictDecode(seed, rt.in()) {
				t.Errorf("%s: seed does not decode: %.200s", rt.path, seed)
			}
			got := serveHelperRoute(rt, trust, seed, false)
			checkHelperRoute(t, rt, trust, seed, false, got)
			if refused := decodeRefusal(rt, trust); got.status != refused.status || got.body != refused.body {
				deep[rt.path] = true
			} else if valid, ok := sameRefusal[rt.path]; ok {
				if v := rt.in(); strictDecode(seed, v) && valid(v) {
					deep[rt.path] = true
				}
			}
			for _, name := range got.calls {
				if allowed, ok := designUngranted[rt.path]; ok && allowed == name {
					exercised[rt.path] = true
				}
			}
		}
	}
	// Each ungranted exception is reached by a seed, so the list cannot go
	// stale or hide a route whose call stopped being recorded.
	for path, name := range designUngranted {
		if !exercised[path] {
			t.Errorf("%s: no seed reaches its ungranted %s", path, name)
		}
	}
	// Every route has a seed the handler decodes (an answer other than its
	// decode refusal, or a valid request for sameRefusal), so the checks after
	// decoding are in the seed corpus.
	if len(deep) < 105 {
		t.Errorf("only %d routes have a seed the handler decodes, want at least 105", len(deep))
	}
	var shallow []string
	for path := range seen {
		if !deep[path] {
			shallow = append(shallow, path)
		}
	}
	sort.Strings(shallow)
	if len(shallow) != 0 {
		t.Errorf("routes without a seed the handler decodes: %v", shallow)
	}
	t.Logf("%d of %d routes have a seed the handler decodes", len(deep), len(seen))
	if len(seen) < 90 {
		t.Fatalf("only %d helper routes listed", len(seen))
	}
}

// FuzzHelperRoutes feeds node-agent bodies to every JSON route of the root
// helper's sockets through the real handlers, with a manager that implements
// every optional interface and fails every call, and a trust key nothing in
// the corpus is signed with. Properties: no panic; at most limit+1 bytes read
// and bounded allocation, also for an unbounded body; no 2xx and no manager
// call other than a read-only lookup without a valid grant; a body the route's
// strict decoder refuses never reaches the manager; an accepted body
// re-encodes stably and refuses an unknown member and a trailing value.
func FuzzHelperRoutes(f *testing.F) {
	routes := helperRoutes()
	trust := fuzzHelperTrust(f)
	requests := helperRouteRequests(f, trust.NodeID)
	for i, rt := range routes {
		for _, seed := range helperSeeds(rt, requests) {
			f.Add(uint8(i), seed, false)
		}
		f.Add(uint8(i), []byte(`{"command":{}}`), true)
	}
	log.SetOutput(io.Discard) // the generic runtime routes log every refused manager call
	f.Cleanup(func() { log.SetOutput(os.Stderr) })
	f.Fuzz(func(t *testing.T, which uint8, body []byte, endless bool) {
		rt := routes[int(which)%len(routes)]
		checkHelperRoute(t, rt, trust, body, endless, serveHelperRoute(rt, trust, body, endless))
	})
}
