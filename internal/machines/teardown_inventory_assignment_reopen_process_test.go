//go:build unix

package machines

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

type assignmentReopenRequest struct {
	Anchor, Challenge string
	Installation      teardownInstallationPins
	Plan, Key, Nonce  [32]byte
}

type assignmentReopenFrame struct {
	Kind  string
	Proof assignmentCustodyProof
	Data  []byte
}

// Each challenge starts a new process with only the operator's public
// configuration. The supervisor retains the digest, scope and signing key.
func TestAssignmentCustodyProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if os.Getenv("SHAPEBOX_TEST_ASSIGNMENT_REOPEN_CHILD") == "1" {
		input := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10))
		output := json.NewEncoder(os.Stdout)
		var req assignmentReopenRequest
		if err := input.Decode(&req); err != nil {
			t.Fatal("missing assignment custody request", err)
		}
		ask := func(kind string, data []byte, reply any) error {
			if err := output.Encode(assignmentReopenFrame{Kind: kind, Data: data}); err != nil {
				return err
			}
			return input.Decode(reply)
		}
		r := assignmentCustodyRestart{
			AnchorPath: req.Anchor, Installation: req.Installation, Challenge: req.Challenge,
			PlanSHA256: req.Plan, Key: req.Key,
			Current: func(context.Context) ([32]byte, error) {
				var pin [32]byte
				err := ask("current", nil, &pin)
				return pin, err
			},
			Scope: func(context.Context) (teardownReviewScope, error) {
				var scope teardownReviewScope
				err := ask("scope", nil, &scope)
				return scope, err
			},
			Sign: func(_ context.Context, msg []byte) ([]byte, error) {
				var sig []byte
				err := ask("sign", msg, &sig)
				return sig, err
			},
		}
		proof, sig, err := r.reply(ctx, req.Nonce)
		kind := "reply"
		if err == ErrConflict {
			kind = "refused"
		} else if err != nil {
			t.Fatal("unexpected custody error", err)
		}
		if err := output.Encode(assignmentReopenFrame{kind, proof, sig}); err != nil {
			t.Fatal(err)
		}
		return
	}

	r, anchor := restartAssignmentFixture(t)
	expected, err := anchor.custodyProof(r.Key)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[32]byte]bool{}
	for _, name := range []string{"initial", "stale", "recovered"} {
		t.Run(name, func(t *testing.T) {
			stale := name == "stale"
			started := false
			authority := assignmentCustodyAuthority{Key: r.Key, Installation: r.Installation, Challenge: r.Challenge}
			authority.Fetch = func(ctx context.Context, nonce [32]byte) (assignmentCustodyProof, []byte, error) {
				if started || seen[nonce] || nonce == [32]byte{} {
					t.Fatal("expected one fresh challenge per process")
				}
				started, seen[nonce] = true, true
				return runAssignmentReopen(t, ctx, r, expected, nonce, stale)
			}
			proof, err := authority.resolve(ctx, r.PlanSHA256)
			if !started || ctx.Err() != nil {
				t.Fatal("missing challenge or expired fixture")
			}
			if stale {
				if err != ErrConflict || proof != (assignmentCustodyProof{}) {
					t.Fatal("accepted obsolete assignment custody")
				}
			} else if err != nil || proof != expected {
				t.Fatal("fresh assignment custody failed", err)
			}
		})
	}
}

func runAssignmentReopen(t *testing.T, ctx context.Context, r assignmentCustodyRestart, expected assignmentCustodyProof, nonce [32]byte, stale bool) (assignmentCustodyProof, []byte, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestAssignmentCustodyProcess$")
	cmd.Env = []string{"SHAPEBOX_TEST_ASSIGNMENT_REOPEN_CHILD=1", "GORACE=atexit_sleep_ms=0"}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatal("assignment custodian exit", err)
		}
	}()
	send := json.NewEncoder(in)
	read := json.NewDecoder(io.LimitReader(out, 64<<10))
	write := func(v any) {
		t.Helper()
		if err := send.Encode(v); err != nil {
			t.Fatal(err)
		}
	}
	write(assignmentReopenRequest{r.AnchorPath, r.Challenge, r.Installation, r.PlanSHA256, r.Key, nonce})
	end := "reply"
	if stale {
		end = "refused"
	}
	pins := 0
	for _, kind := range []string{"current", "current", "scope", "current", "sign", "current", "scope", "current", end} {
		var f assignmentReopenFrame
		if err := read.Decode(&f); err != nil || f.Kind != kind {
			t.Fatal("unexpected assignment custody frame", f.Kind, "want", kind, err)
		}
		if kind != "reply" && (f.Proof != (assignmentCustodyProof{}) || (kind != "sign" && f.Data != nil)) {
			t.Fatal("premature assignment custody evidence")
		}
		switch kind {
		case "current":
			pins++
			pin, err := r.Current(ctx)
			if err != nil || pin != expected.Anchor {
				t.Fatal("unexpected retained digest", err)
			}
			if stale && pins == 5 {
				pin[0] ^= 1
			}
			write(pin)
		case "scope":
			scope, err := r.Scope(ctx)
			if err != nil {
				t.Fatal(err)
			}
			write(scope)
		case "sign":
			msg, err := expected.message(nonce, r.Key)
			if err != nil || !bytes.Equal(f.Data, msg) {
				t.Fatal("unexpected signing request")
			}
			sig, err := r.Sign(ctx, msg)
			if err != nil {
				t.Fatal(err)
			}
			write(sig)
		case "reply":
			return f.Proof, f.Data, nil
		case "refused":
			return assignmentCustodyProof{}, nil, ErrConflict
		}
	}
	t.Fatal("missing assignment custody reply")
	return assignmentCustodyProof{}, nil, ErrConflict
}
