//go:build linux

package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

type transitionFailureFake struct {
	transitionResumeFake
	prepareErr, executeErr error
}

func (f *transitionFailureFake) PrepareTransitionResume(ctx context.Context, q hostruntime.TransitionResumePreparationRequest, public string, policy hostruntime.PolicyObserver) (hostruntime.TransitionResumePreparation, error) {
	if f.prepareErr != nil {
		f.calls++
		return hostruntime.TransitionResumePreparation{}, f.prepareErr
	}
	return f.transitionResumeFake.PrepareTransitionResume(ctx, q, public, policy)
}
func (f *transitionFailureFake) ExecuteTransitionResume(ctx context.Context, a hostruntime.TransitionExecutionAuthorization) (hostruntime.TransitionResumeResult, error) {
	if f.executeErr != nil {
		f.calls++
		return hostruntime.TransitionResumeResult{}, f.executeErr
	}
	return f.transitionResumeFake.ExecuteTransitionResume(ctx, a)
}

// CKP-12 remainder: a failed transition preparation or launch, and a
// generation refusal, cross the real helper handler and the real node-side
// client over a Unix socket. Status, body and the client's error text are
// unchanged; the typed cause arrives only in the validated header, the
// helper journals checkpoint_transition_resume_failure with its phase, and
// no error text, guest byte or grant reaches either.
func TestTransitionResumeFailureCauseCrossesHelperSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the transition client authenticates a root helper peer")
	}
	secret := "GUEST_SECRET /private/path \x1b[31m"
	for _, tc := range []struct {
		name, phase      string
		prepareErr       error
		executeErr       error
		staleGeneration  bool
		status           int
		body             string
		want             hostruntime.FailureCause
		journaled        bool
		managerCallsWant int
	}{
		{name: "prepare provenance", phase: "prepare", prepareErr: &hostruntime.CheckpointResumeFailure{Stage: "transition_provenance", Err: fmt.Errorf("%s: %w", secret, hostruntime.ErrGenerationConflict)},
			status: 409, body: "transition preparation unavailable\n", want: hostruntime.FailureCause{Version: 1, Stage: "transition_provenance", Class: "unknown"}, journaled: true, managerCallsWant: 1},
		{name: "prepare payload errno", phase: "prepare", prepareErr: &hostruntime.CheckpointResumeFailure{Stage: "transition_payload", Err: &os.PathError{Op: "open", Path: "/" + secret, Err: syscall.ENOENT}},
			status: 409, body: "transition preparation unavailable\n", want: hostruntime.FailureCause{Version: 1, Stage: "transition_payload", Class: "not_found", Errno: int(syscall.ENOENT), ErrnoName: "ENOENT"}, journaled: true, managerCallsWant: 1},
		{name: "launch runtime network", phase: "launch", executeErr: errors.Join(&hostruntime.CheckpointResumeFailure{Stage: "network_probe", Probe: "dns-allow", Err: fmt.Errorf("%s: %w", secret, context.DeadlineExceeded)}, hostruntime.ErrRecoveryRequired),
			status: 409, body: "transition execution unavailable; use exact lookup\n", want: hostruntime.FailureCause{Version: 1, Stage: "network_probe", Class: "deadline_exceeded", Probe: "dns-allow"}, journaled: true, managerCallsWant: 2},
		{name: "launch claim busy", phase: "launch", executeErr: &hostruntime.CheckpointResumeFailure{Stage: "fleet_capacity", Err: fmt.Errorf("%s: %w", secret, hostruntime.ErrBusy)},
			status: 409, body: "transition execution unavailable; use exact lookup\n", want: hostruntime.FailureCause{Version: 1, Stage: "fleet_capacity", Class: "busy"}, journaled: true, managerCallsWant: 2},
		{name: "launch opaque", phase: "launch", executeErr: errors.New(secret),
			status: 409, body: "transition execution unavailable; use exact lookup\n", want: hostruntime.FailureCause{Version: 1, Stage: "unknown", Class: "unknown"}, journaled: true, managerCallsWant: 2},
		{name: "launch stale generation", phase: "launch", staleGeneration: true,
			status: 403, body: "transition generation changed\n", want: hostruntime.FailureCause{Version: 1, Stage: "transition_generation", Class: "invalid", Message: "node generation changed"}, journaled: true, managerCallsWant: 1},
		{name: "prepare stale generation", phase: "prepare", staleGeneration: true,
			status: 403, body: "invalid transition authority\n", want: hostruntime.FailureCause{Version: 1, Stage: "transition_generation", Class: "invalid", Message: "node generation changed"}, journaled: true, managerCallsWant: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			collect, _ := transitiontest.Collect()
			c := collect.Resume.Command
			now := time.Now().UTC()
			q := hostruntime.TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			fake := &transitionFailureFake{transitionResumeFake: transitionResumeFake{result: collect.Resume}, prepareErr: tc.prepareErr, executeErr: tc.executeErr}
			current := c.Evidence.Target.Qualification
			stale := func() { current.PreflightPolicySHA256 = strings.Repeat("9", 64) }
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: current, SHA256: current.SHA256()}, nil
			}, transitionPolicy: func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }, transitionContext: func(ctx context.Context) context.Context { return ctx }}
			var header, body string
			var status int
			socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				rec := &recordingWriter{ResponseWriter: w}
				h.ServeHTTP(rec, req)
				status, header, body = rec.status, w.Header().Get(FailureCauseHeader), rec.body.String()
			}))
			g, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionPrepareScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, now, q.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			old, flags := log.Writer(), log.Flags()
			log.SetOutput(&logs)
			log.SetFlags(0)
			defer func() { log.SetOutput(old); log.SetFlags(flags) }()
			var signature string
			if tc.phase == "prepare" {
				if tc.staleGeneration {
					stale()
				}
				signature = g.Signature
				_, err = PrepareTransitionResume(context.Background(), socket, q, g)
			} else {
				p, e := PrepareTransitionResume(context.Background(), socket, q, g)
				if e != nil {
					t.Fatal("preparation", e)
				}
				logs.Reset()
				x := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p}
				grant, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, x.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, p.PreparedAt, p.PreparedAt.Add(20*time.Second))
				if e != nil {
					t.Fatal(e)
				}
				if tc.staleGeneration {
					stale()
				}
				signature = grant.Signature
				_, err = ExecuteTransitionResume(context.Background(), socket, hostruntime.TransitionExecutionAuthorization{Version: 1, Execution: x, Grant: grant})
			}
			if err == nil || err.Error() != "helper probe rejected" || fake.calls != tc.managerCallsWant {
				t.Fatalf("client error contract changed: %v calls=%d", err, fake.calls)
			}
			if status != tc.status || body != tc.body {
				t.Fatalf("helper refusal changed: %d %q", status, body)
			}
			var rejection *HelperRejection
			if !errors.As(err, &rejection) || rejection.Status != tc.status {
				t.Fatal("status not typed", err)
			}
			got, ok := hostruntime.FailureCauseOf(err)
			if !ok || got != tc.want {
				t.Fatalf("cause\n got %+v %t\nwant %+v", got, ok, tc.want)
			}
			for _, leak := range []string{"GUEST_SECRET", "private", "\x1b", signature} {
				if strings.Contains(header, leak) || strings.Contains(logs.String(), leak) {
					t.Fatalf("leaked %q: header=%s log=%s", leak, header, logs.String())
				}
			}
			var event map[string]any
			if !tc.journaled {
				if logs.Len() != 0 {
					t.Fatal("unexpected journal", logs.String())
				}
				return
			}
			if json.Unmarshal(logs.Bytes(), &event) != nil || event["version"] != float64(1) || event["event"] != "checkpoint_transition_resume_failure" || event["phase"] != tc.phase || event["stage"] != tc.want.Stage || event["class"] != tc.want.Class || event["operation_id"] != c.Identity.OperationID || event["command_sha256"] != c.SHA256() || event["checkpoint_id"] != c.Manifest.CheckpointID {
				t.Fatal("journal event", logs.String())
			}
			if tc.want.Errno != 0 && (event["errno"] != float64(tc.want.Errno) || event["errno_name"] != tc.want.ErrnoName) {
				t.Fatal("journal lost errno", logs.String())
			}
			if strings.Contains(logs.String(), `"event":"checkpoint_resume_failure"`) {
				t.Fatal("transition failure used the ordinary v1 event")
			}
		})
	}
}

// An unverified preparation grant is refused 403 with the unchanged body; the
// cause names the authority check and nothing is journaled.
func TestTransitionResumeAuthorityRefusalCause(t *testing.T) {
	collect, _ := transitiontest.Collect()
	c := collect.Resume.Command
	now := time.Now().UTC()
	q := hostruntime.TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	otherKey, _ := executiongrant.GenerateKey()
	other, _ := executiongrant.NewSigner(otherKey)
	fake := &transitionFailureFake{transitionResumeFake: transitionResumeFake{result: collect.Resume}}
	for _, tc := range []struct {
		name   string
		h      *runtimeHandler
		signer *executiongrant.Signer
		want   hostruntime.FailureCause
	}{
		{"grant", &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
			return hostruntime.GenerationObservation{}, errors.New("unused")
		}, transitionPolicy: func(context.Context, string) (string, error) { return "", nil }, transitionContext: func(ctx context.Context) context.Context { return ctx }}, other,
			hostruntime.FailureCause{Version: 1, Stage: "transition_authority", Class: "permission", Message: "preparation grant refused"}},
		{"configuration", &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}, signer,
			hostruntime.FailureCause{Version: 1, Stage: "transition_validation", Class: "invalid", Message: "helper transition configuration missing"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := tc.signer.SignCheckpoint(executiongrant.CheckpointTransitionPrepareScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, now, q.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			var body string
			var status int
			socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				rec := &recordingWriter{ResponseWriter: w}
				tc.h.ServeHTTP(rec, req)
				status, body = rec.status, rec.body.String()
			}))
			var logs bytes.Buffer
			old, flags := log.Writer(), log.Flags()
			log.SetOutput(&logs)
			log.SetFlags(0)
			defer func() { log.SetOutput(old); log.SetFlags(flags) }()
			_, err = PrepareTransitionResume(context.Background(), socket, q, g)
			if err == nil || err.Error() != "helper probe rejected" || fake.calls != 0 || status != 403 || body != "invalid transition authority\n" {
				t.Fatalf("refusal changed: %v %d %q calls=%d", err, status, body, fake.calls)
			}
			if got, ok := hostruntime.FailureCauseOf(err); !ok || got != tc.want {
				t.Fatalf("cause %+v %t", got, ok)
			}
			if logs.Len() != 0 {
				t.Fatal("unverified refusal journaled", logs.String())
			}
		})
	}
}

// Provenance: transitionStale answers only host literals, and every
// TransitionRefusalCause in the helper passes literals (or that answer).
// Every non-test file of the package is scanned (#668 review), so a new
// call site elsewhere in the helper is pinned too.
func TestTransitionRefusalCauseArgumentsAreHostLiterals(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	literal := func(e ast.Expr) bool { l, ok := e.(*ast.BasicLit); return ok && l.Kind == token.STRING }
	refusals, returns, staleAssigns := 0, 0, 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.FuncDecl:
				if v.Name.Name == "transitionStale" {
					ast.Inspect(v.Body, func(n ast.Node) bool {
						if r, ok := n.(*ast.ReturnStmt); ok {
							returns++
							if len(r.Results) != 1 || !literal(r.Results[0]) {
								t.Errorf("%s: transitionStale returns a non-literal", fset.Position(r.Pos()))
							}
						}
						return true
					})
				}
			case *ast.AssignStmt:
				for _, lhs := range v.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Message" {
						t.Errorf("%s: helper code assigns a cause Message", fset.Position(v.Pos()))
					}
				}
				// #668 review: the one non-literal detail, stale, comes only
				// from transitionStale, whose returns are literals.
				for i, lhs := range v.Lhs {
					if id, ok := lhs.(*ast.Ident); !ok || id.Name != "stale" {
						continue
					}
					staleAssigns++
					fromStale := false
					if len(v.Rhs) == len(v.Lhs) {
						if call, ok := v.Rhs[i].(*ast.CallExpr); ok {
							sel, ok := call.Fun.(*ast.SelectorExpr)
							fromStale = ok && sel.Sel.Name == "transitionStale"
						}
					}
					if !fromStale {
						t.Errorf("%s: stale is not assigned from transitionStale", fset.Position(v.Pos()))
					}
				}
			case *ast.ValueSpec:
				for _, id := range v.Names {
					if id.Name == "stale" {
						t.Errorf("%s: stale is declared outside a transitionStale assignment", fset.Position(id.Pos()))
					}
				}
			case *ast.CompositeLit:
				// #668 review: helper code never builds a cause message
				// itself; messages come only from hostruntime's projection
				// and TransitionRefusalCause.
				if sel, ok := v.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "FailureCause" {
					for _, el := range v.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							t.Errorf("%s: positional FailureCause literal", fset.Position(v.Pos()))
							continue
						}
						if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Message" {
							t.Errorf("%s: FailureCause literal sets Message", fset.Position(v.Pos()))
						}
					}
				}
			case *ast.CallExpr:
				if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "TransitionRefusalCause" {
					refusals++
					for i, arg := range v.Args {
						if id, ok := arg.(*ast.Ident); ok && i == 2 && id.Name == "stale" {
							continue
						}
						if !literal(arg) {
							t.Errorf("%s: TransitionRefusalCause argument %d is not a literal", fset.Position(arg.Pos()), i)
						}
					}
				}
			}
			return true
		})
	}
	if refusals < 7 || returns < 7 || staleAssigns < 2 {
		t.Fatal("scan found too few sites", refusals, returns, staleAssigns)
	}
}
