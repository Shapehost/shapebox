package checkpoint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var dfOrdinary = []string{"publish", "source-exit", "claim", "running", "resume-exit", "retire", "collect"}
var dfRetry = []string{"publish", "source-exit", "claim", "unlaunched-retire", "retry-claim", "retry-running", "retry-exit", "retry-retire", "retry-collect"}
var dfTransition = []string{"publish", "source-exit", "claim", "unlaunched-retire", "transition-claim", "transition-running", "transition-exit", "transition-retire", "transition-collect"}

// dfTerminal collects a launched resume's checkpoint through the ordinary
// terminal path, which keeps the resume_claimed owner.
var dfTerminal = []string{"publish", "source-exit", "claim", "terminal-collect"}

type dfInputs struct {
	m       Manifest
	p       ResumeTransitionProof
	r       ResumeIdentity
	runtime RuntimeIdentity
	exit    ExitProof
	refs    []ResumeRetirementDisposalReference
	// owner binds transition collection to the retired transition record.
	owner string
	// terminal is the ordinary terminal-collection authority for the claim.
	terminal OrdinaryTerminalCollectionAuthority
}

func (in *dfInputs) unlaunched() UnlaunchedResumeRetirement {
	m := in.m
	return UnlaunchedResumeRetirement{Version: 1, Resume: resumeIdentity(m), ManifestSHA256: m.SHA256(), ReceiptSHA256: strings.Repeat("3", 64), QuarantineSHA256: strings.Repeat("4", 64), RetainedDiskMiB: 128, RetiredAt: m.CreatedAt.Add(2 * time.Second)}
}

// bindTransition derives the ownership-transfer inputs from the durable v2
// ownership left by an unlaunched retirement.
func (in *dfInputs) bindTransition(prior Ownership) {
	m := in.m
	retired := prior.RetiredAttempts[0]
	in.r = ResumeIdentity{OperationID: strings.Repeat("7", 32), AssignmentID: strings.Repeat("8", 32), AssignmentEpoch: 1, MachineGeneration: m.Source.Generation + 2, NodeGenerationSHA256: strings.Repeat("9", 64), CommandSHA256: strings.Repeat("a", 64), PreviousRetirementSHA256: retired.SHA256()}
	r := in.r
	in.p = ResumeTransitionProof{Version: 1, TransitionID: strings.Repeat("b", 32), ManifestSHA256: m.SHA256(), PriorOwnershipSHA256: OwnershipSHA256(prior), PriorRevision: prior.Revision, SourceNodeGenerationSHA256: m.Source.NodeGenerationSHA256, TargetNodeGenerationSHA256: r.NodeGenerationSHA256, PolicySHA256: strings.Repeat("c", 64), EvidenceSHA256: strings.Repeat("d", 64), OperationID: r.OperationID, AssignmentID: r.AssignmentID, AssignmentEpoch: r.AssignmentEpoch, MachineGeneration: r.MachineGeneration}
	in.runtime = RuntimeIdentity{OperationID: r.OperationID, CommandSHA256: r.CommandSHA256, HostBootID: m.Compatibility.HostBootID, PID: 777, StartTicks: 12, CgroupDevice: 3, CgroupInode: 90}
	in.exit = ExitProof{Runtime: in.runtime, ReceiptSHA256: strings.Repeat("f", 64), ExitedAt: m.CreatedAt.Add(6 * time.Second)}
	in.refs = []ResumeRetirementDisposalReference{{Version: 1, OperationID: strings.Repeat("5", 32), RetirementSHA256: retired.SHA256(), ReceiptSHA256: strings.Repeat("6", 64), DisposedAt: retired.RetiredAt.Add(time.Second)}}
}

// A same-host retry has the same retirement chain as a transition, but
// keeps the original node generation and uses the ordinary v2 owner.
func (in *dfInputs) retryIdentity() ResumeIdentity {
	r := in.r
	r.NodeGenerationSHA256 = in.m.Source.NodeGenerationSHA256
	return r
}

// dfStep runs one durable store step with deterministic inputs. fresh is the
// claim's launch authority and false for every other step.
func dfStep(ctx context.Context, s *Store, in *dfInputs, step string) (fresh bool, err error) {
	m := in.m
	id, pin := m.CheckpointID, m.SHA256()
	switch step {
	case "publish":
		_, err = s.Publish(ctx, m, faultSources())
	case "source-exit":
		_, err = s.RecordSourceExit(ctx, id, pin, sourceProof(m))
	case "claim":
		var o Ownership
		if o, fresh, err = s.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility); err == nil && in.terminal.Version == 0 {
			in.terminal = OrdinaryTerminalCollectionAuthority{Version: 1, OperationID: strings.Repeat("8", 32), OwnershipSHA256: OwnershipSHA256(o), RecoverySHA256: strings.Repeat("d", 64), DisposalSHA256: strings.Repeat("e", 64), TerminalAt: m.CreatedAt.Add(3 * time.Second)}
		}
	case "running":
		_, err = s.RecordResumeRunning(ctx, id, pin, resumeIdentity(m), faultRuntime(m))
	case "resume-exit":
		_, err = s.RecordResumeExit(ctx, id, pin, resumeIdentity(m), faultResumeExit(m))
	case "retire":
		_, err = s.Retire(ctx, id, pin)
	case "collect":
		_, err = s.Collect(ctx, id, pin)
	case "unlaunched-retire":
		var o Ownership
		if o, err = s.RecordUnlaunchedResumeRetirement(ctx, id, pin, in.unlaunched()); err == nil && in.r.OperationID == "" {
			in.bindTransition(o)
		}
	case "retry-claim":
		_, fresh, err = s.ClaimResume(ctx, id, pin, in.retryIdentity(), m.Compatibility)
	case "retry-running":
		_, err = s.RecordResumeRunning(ctx, id, pin, in.retryIdentity(), in.runtime)
	case "retry-exit":
		_, err = s.RecordResumeExit(ctx, id, pin, in.retryIdentity(), in.exit)
	case "retry-retire":
		_, err = s.RetireAfterResumeDisposals(ctx, id, pin, in.refs)
	case "retry-collect":
		_, err = s.CollectAfterResumeDisposals(ctx, id, pin, in.refs)
	case "transition-claim":
		_, fresh, err = s.ClaimTransitionResume(ctx, id, pin, in.p, in.r, m.Compatibility)
	case "transition-running":
		_, err = s.RecordTransitionRunning(ctx, id, pin, in.r, in.runtime)
	case "transition-exit":
		_, err = s.RecordTransitionExit(ctx, id, pin, in.r, in.exit)
	case "transition-retire":
		var o TransitionOwnership
		if o, err = s.RetireTransition(ctx, id, pin, in.r, in.refs, nil); err == nil && in.owner == "" {
			in.owner = o.SHA256()
		}
	case "transition-collect":
		_, err = s.CollectTransition(ctx, id, pin, in.owner)
	case "terminal-collect":
		_, err = s.CollectOrdinaryTerminal(ctx, id, pin, in.terminal)
	default:
		err = fmt.Errorf("unknown step %q", step)
	}
	return fresh, err
}

// Production code must never install the test-only seams.
func TestDurableSeamIsOnlyInstalledByTests(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			a, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, lhs := range a.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && (id.Name == "durableHook" || id.Name == "faultBoundary") {
					t.Errorf("%s assigns %s", fset.Position(a.Pos()), id.Name)
				}
			}
			return true
		})
	}
	if durableHook != nil || faultBoundary != nil {
		t.Fatal("seam installed at package initialisation")
	}
}

// With no hook installed every wrapper is exactly the original call.
func TestDurableSeamDefaultPathIsPassThrough(t *testing.T) {
	if durableHook != nil {
		t.Fatal("hook installed")
	}
	f, err := os.CreateTemp(t.TempDir(), "seam")
	if err != nil {
		t.Fatal(err)
	}
	if w, ok := durableWriter(f, "x").(*os.File); !ok || w != f {
		t.Fatal("default writer is not the file itself")
	}
	if e := syncFile(f, "x"); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if a, b := syncFile(f, "x"), f.Sync(); a == nil || a.Error() != b.Error() {
		t.Fatalf("closed-file sync changed: %v vs %v", a, b)
	}
	if a, b := syncDir(-1, "x"), unix.Fsync(-1); a != b {
		t.Fatalf("directory sync changed: %v vs %v", a, b)
	}
	calls := 0
	sentinel := errors.New("sentinel")
	if e := namespaceOp("rename", "x", func() error { calls++; return sentinel }); e != sentinel || calls != 1 {
		t.Fatalf("namespace op changed: %v after %d calls", e, calls)
	}
}

func seamTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if info.IsDir() {
			out[rel+"/"] = []byte(info.Mode().String())
			return nil
		}
		// Provenance and intents bind inode numbers; compare their existence only.
		if info.Size() > 1<<20 || strings.HasSuffix(rel, ".provenance.json") || strings.HasSuffix(rel, ".collection-intent.json") {
			out[rel] = []byte(info.Mode().String())
			return nil
		}
		b, err := os.ReadFile(p)
		out[rel] = append([]byte(info.Mode().String()), b...)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A hook that observes without injecting leaves every result and every byte
// unchanged, and sees each durable boundary in program order.
func TestDurableSeamObservingHookPreservesBehaviour(t *testing.T) {
	ctx := context.Background()
	steps := []string{"publish", "source-exit", "claim", "running", "resume-exit", "retire"}
	run := func(observe bool) (map[string][]byte, []string) {
		s, root, m, _ := storeFixture(t)
		in := &dfInputs{m: m}
		var seen []string
		if observe {
			durableHook = func(op durableOp) error {
				if !op.Done && op.Kind != "write" {
					seen = append(seen, op.Kind+" "+op.Label)
				}
				return nil
			}
			defer func() { durableHook = nil }()
		}
		for _, step := range steps {
			if _, e := dfStep(ctx, s, in, step); e != nil {
				t.Fatal(step, e)
			}
		}
		return seamTree(t, root), seen
	}
	plain, _ := run(false)
	observed, seen := run(true)
	if len(plain) != len(observed) {
		t.Fatalf("tree shape changed: %d vs %d entries", len(plain), len(observed))
	}
	for k, v := range plain {
		if !bytes.Equal(observed[k], v) {
			t.Fatalf("entry %s changed under an observing hook", k)
		}
	}
	id := fixtureManifest().CheckpointID
	want := []string{"mkdir publish-stage"}
	for _, n := range []string{RootFileName, DataFileName, MemoryFileName, StateFileName} {
		want = append(want, "fsync publish-artifact:"+n)
	}
	want = append(want, "fsync publish-manifest", "dirfsync publish-stage",
		"fsync metadata-temp:"+id+".provenance.json", "link metadata-record:"+id+".provenance.json", "unlink metadata-temp:"+id+".provenance.json", "dirfsync metadata-root:"+id+".provenance.json",
		"rename publish-directory", "dirfsync publish-root")
	for range steps[1:] {
		want = append(want, "fsync owner-temp", "rename owner-record", "dirfsync owner-root")
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("boundary order:\n%s\nwant:\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}
}

// failRootSync fails the named directory fsync once, then records the
// operations of the retry.
type replayProbe struct {
	fail   string
	failed bool
	ops    []string
}

func (p *replayProbe) hook(op durableOp) error {
	if !op.Done && op.Kind == "dirfsync" && op.Label == p.fail && !p.failed {
		p.failed = true
		return unix.EIO
	}
	if op.Done && op.Err == nil && op.Kind != "write" {
		p.ops = append(p.ops, op.Kind+" "+op.Label)
	}
	return nil
}

// Regression: after the directory fsync that commits a step failed, a retry on
// the same handle (or a replay after restart) found the renamed record in the
// page cache and reported success without any barrier. A power loss could then
// revert the record the caller had been told was committed. Every replay that
// reports success now issues its own directory fsync first.
func TestReplayReportsSuccessOnlyAfterADirectoryBarrier(t *testing.T) {
	ctx := context.Background()
	steps := []string{"publish", "source-exit", "claim", "running", "resume-exit", "retire"}
	for i, step := range steps {
		t.Run(step, func(t *testing.T) {
			s, _, m, _ := storeFixture(t)
			in := &dfInputs{m: m}
			for _, prior := range steps[:i] {
				if _, e := dfStep(ctx, s, in, prior); e != nil {
					t.Fatal(prior, e)
				}
			}
			p := &replayProbe{fail: "owner-root"}
			if step == "publish" {
				p.fail = "publish-root"
			}
			durableHook = p.hook
			defer func() { durableHook = nil }()
			if _, e := dfStep(ctx, s, in, step); !errors.Is(e, unix.EIO) || !p.failed {
				t.Fatalf("commit barrier failure not reported: %v", e)
			}
			p.ops = nil
			fresh, e := dfStep(ctx, s, in, step)
			if e != nil || fresh {
				t.Fatalf("replay: fresh=%v %v", fresh, e)
			}
			if len(p.ops) == 0 || !strings.HasPrefix(p.ops[len(p.ops)-1], "dirfsync ") {
				t.Fatalf("replay reported success without a directory barrier: %v", p.ops)
			}
		})
	}
}

// Regression: a collection intent whose directory fsync failed (or whose writer
// died before it) was visible to the replay, which unlinked the memory file and
// fsynced the checkpoint directory while the intent itself was still not
// durable. A power loss then left payload deleted with no intent: premature
// memory collection. The replay now makes the intent durable first, and a
// replayed receipt is likewise made durable before success is reported.
func TestCollectReplayMakesIntentAndReceiptDurableFirst(t *testing.T) {
	ctx := context.Background()
	for _, record := range []string{".collection-intent.json", ".collected.json"} {
		t.Run(strings.TrimPrefix(record, "."), func(t *testing.T) {
			s, _, m, _ := storeFixture(t)
			in := &dfInputs{m: m}
			for _, prior := range dfOrdinary[:6] {
				if _, e := dfStep(ctx, s, in, prior); e != nil {
					t.Fatal(prior, e)
				}
			}
			p := &replayProbe{fail: "metadata-root:" + m.CheckpointID + record}
			durableHook = p.hook
			defer func() { durableHook = nil }()
			if _, e := s.Collect(ctx, m.CheckpointID, m.SHA256()); !errors.Is(e, unix.EIO) || !p.failed {
				t.Fatalf("collection barrier failure not reported: %v", e)
			}
			p.ops = nil
			if _, e := s.Collect(ctx, m.CheckpointID, m.SHA256()); e != nil {
				t.Fatal("replay", e)
			}
			if len(p.ops) == 0 || p.ops[0] != "dirfsync collect-replay-root" || !strings.HasPrefix(p.ops[len(p.ops)-1], "dirfsync ") {
				t.Fatalf("replay progressed before its record was durable: %v", p.ops)
			}
		})
	}
}
