package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
	"time"
)

func transitionTerminalFixture(t *testing.T, kind string) (TransitionTerminalCommand, TransitionTerminalResult) {
	t.Helper()
	resume := transitionExecutionFixture(t)
	owner := checkpoint.TransitionOwnership{Version: 3, CheckpointID: resume.Manifest.CheckpointID, ManifestSHA256: resume.ManifestSHA256, Revision: resume.PriorOwnership.Revision + 1, Phase: "transition_claimed", PriorOwnership: resume.PriorOwnership, Transition: resume.Proof, Resume: resume.ResumeIdentity()}
	if kind == "dead_exit" {
		runtime := checkpointRuntimeFixture(resume.Identity.OperationID, resume.SHA256(), resume.CurrentCompatibility.HostBootID)
		owner.Runtime = &runtime
		owner.Phase = "transition_running"
		owner.Revision++
	}
	at := resume.IssuedAt.Add(time.Second)
	c := TransitionTerminalCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: resume, ExpectedOwnership: owner, Kind: kind, IssuedAt: at}
	p := TransitionTerminalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("b", 64), PreparedAt: at, ExpiresAt: at.Add(time.Minute)}
	r := TransitionTerminalResult{Version: 1, Command: c, Preparation: p, CompletedAt: at.Add(time.Second)}
	if kind == "dead_exit" {
		r.PreparedSHA256 = strings.Repeat("b", 64)
		r.LaunchedSHA256 = strings.Repeat("c", 64)
		r.Exit = &checkpoint.ExitProof{Runtime: *owner.Runtime, ExitedAt: r.CompletedAt}
		r.Exit.ReceiptSHA256 = r.exitReceiptSHA256()
	} else {
		r.QuarantineSHA256 = strings.Repeat("c", 64)
		r.RetainedDiskMiB = 64
	}
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatal("invalid terminal fixture", kind)
	}
	return c, r
}
func TestTransitionTerminalContractsPreserveDistinctAuthority(t *testing.T) {
	for _, kind := range []string{"dead_exit", "never_launched"} {
		t.Run(kind, func(t *testing.T) {
			c, r := transitionTerminalFixture(t, kind)
			before := c.Resume.Manifest.SHA256()
			for _, change := range []string{"kind", "generation", "operation", "owner", "command", "expired", "inventory", "proof"} {
				t.Run(change, func(t *testing.T) {
					altered := r
					if r.Exit != nil {
						cp := *r.Exit
						altered.Exit = &cp
					}
					switch change {
					case "kind":
						altered.Command.Kind = "unknown"
					case "generation":
						altered.Command.Resume.Identity.NodeGenerationSHA256 = strings.Repeat("f", 64)
					case "operation":
						altered.Command.OperationID = c.Resume.Identity.OperationID
					case "owner":
						altered.Command.ExpectedOwnership.Revision++
					case "command":
						altered.Preparation.CommandSHA256 = strings.Repeat("f", 64)
					case "expired":
						altered.CompletedAt = altered.Preparation.ExpiresAt
					case "inventory":
						altered.Preparation.InventorySHA256 = ""
					case "proof":
						if altered.Exit != nil {
							altered.Exit.ReceiptSHA256 = strings.Repeat("f", 64)
						} else {
							altered.QuarantineSHA256 = ""
						}
					}
					if altered.ValidFor(c) {
						t.Fatal("altered terminal accepted")
					}
				})
			}
			if before != c.Resume.Manifest.SHA256() {
				t.Fatal("source changed")
			}
			if kind == "never_launched" {
				proof := r.StoreRetirement()
				if proof.ClaimSHA256 != c.ExpectedOwnership.ClaimSHA256() || proof.ReceiptSHA256 != r.SHA256() {
					t.Fatal("wrong store reference")
				}
			} else if r.StoreRetirement().Version != 0 {
				t.Fatal("exit fabricated retirement")
			}
		})
	}
}
func TestTransitionDisposalRejectsExitAndBindsExactQuarantine(t *testing.T) {
	_, r := transitionTerminalFixture(t, "never_launched")
	c := TransitionDisposalCommand{Version: 1, OperationID: strings.Repeat("1", 32), Retirement: r, IssuedAt: r.CompletedAt.Add(time.Second)}
	if !c.Valid() {
		t.Fatal("valid disposal rejected")
	}
	_, dead := transitionTerminalFixture(t, "dead_exit")
	bad := c
	bad.Retirement = dead
	if bad.Valid() {
		t.Fatal("dead runtime treated as never launched")
	}
	p := TransitionDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: strings.Repeat("a", 64), SessionID: strings.Repeat("d", 32), InventorySHA256: strings.Repeat("b", 64), PreparedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	result := TransitionDisposalResult{Version: 1, Command: c, Preparation: p, QuarantineSHA256: r.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: c.CopyBudgetMiB(), CompletedAt: c.IssuedAt.Add(time.Second)}
	if !result.ValidFor(c) || !result.StoreDisposal().Valid() {
		t.Fatal("valid disposal result refused")
	}
	result.ReleasedCopyDiskMiB++
	if result.ValidFor(c) {
		t.Fatal("overcredit accepted")
	}
}

func TestTransitionTerminalProjectionRequiresTypedIntentAndExactExit(t *testing.T) {
	c, r := transitionTerminalFixture(t, "dead_exit")
	id := c.Resume.Identity.OperationID
	suspend := c.Resume.Manifest.Source.SuspendOperationID
	g := checkpointProjection{transitionResumes: map[string]TransitionResumeCommand{id: c.Resume}, transitionOwners: map[string]checkpoint.TransitionOwnership{suspend: c.ExpectedOwnership}, transitionTerminals: map[string]TransitionTerminalCommand{id: c}, transitionTerminated: map[string]TransitionTerminalResult{id: r}}
	if err := validateTransitionProjection(g); err != nil {
		t.Fatal("valid intent/result boundary", err)
	}
	// A durable result before the ownership mutation is repairable but never
	// proof that an unrelated ownership exit occurred.
	owner := c.ExpectedOwnership
	owner.Phase = "transition_exited"
	owner.Revision++
	owner.ResumeExit = r.Exit
	g.transitionOwners[suspend] = owner
	g.exited = map[string]checkpoint.ExitProof{id: *r.Exit}
	if err := validateTransitionProjection(g); err != nil {
		t.Fatal("valid recorded exit", err)
	}
	wrong := *r.Exit
	wrong.ReceiptSHA256 = strings.Repeat("f", 64)
	g.exited[id] = wrong
	if validateTransitionProjection(g) == nil {
		t.Fatal("substituted exit accepted")
	}
	g.exited[id] = *r.Exit
	delete(g.transitionTerminals, id)
	if validateTransitionProjection(g) == nil {
		t.Fatal("orphan terminal result accepted")
	}
	g.transitionTerminals[id] = c
	g.resumes = map[string]ResumeCommand{id: {}}
	if validateTransitionProjection(g) == nil {
		t.Fatal("legacy identity collision accepted")
	}
}

func TestTransitionUnacknowledgedContractBindsRealLaunchedIdentity(t *testing.T) {
	c, r := transitionTerminalFixture(t, "dead_exit")
	runtime := *c.ExpectedOwnership.Runtime
	c.ExpectedOwnership.Phase = "transition_claimed"
	c.ExpectedOwnership.Revision--
	c.ExpectedOwnership.Runtime = nil
	c.Unacknowledged = &TransitionLaunchedIdentity{Runtime: runtime, PreparedSHA256: r.PreparedSHA256, LaunchedSHA256: r.LaunchedSHA256}
	if !c.Valid() {
		t.Fatal("claimed actual launch refused")
	}
	r.Command = c
	r.Preparation.CommandSHA256 = c.SHA256()
	r.Exit.ReceiptSHA256 = r.exitReceiptSHA256()
	if !r.ValidFor(c) {
		t.Fatal("real exit receipt refused")
	}
	for _, kind := range []string{"missing", "pid", "command", "boot", "prepared-hash", "launched-hash", "running", "never"} {
		t.Run(kind, func(t *testing.T) {
			altered := c
			copy := *c.Unacknowledged
			altered.Unacknowledged = &copy
			switch kind {
			case "missing":
				altered.Unacknowledged = nil
			case "pid":
				copy.Runtime.PID = 0
			case "command":
				copy.Runtime.CommandSHA256 = strings.Repeat("f", 64)
			case "boot":
				copy.Runtime.HostBootID = "01234567-89ab-cdef-0123-456789abcdaa"
			case "prepared-hash":
				copy.PreparedSHA256 = ""
			case "launched-hash":
				copy.LaunchedSHA256 = ""
			case "running":
				altered.ExpectedOwnership.Phase = "transition_running"
				altered.ExpectedOwnership.Revision++
				altered.ExpectedOwnership.Runtime = &runtime
			case "never":
				altered.Kind = "never_launched"
			}
			if altered.Valid() {
				t.Fatal("invalid unacknowledged command accepted")
			}
		})
	}
}
