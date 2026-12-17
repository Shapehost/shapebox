//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Each challenge starts a clean custodian. The supervisor models the
// external signer and current record service. No private key goes to the
// child and neither file is used by the supervisor to choose a digest.
type reopenRequest struct {
	Selector, Anchor, Challenge string
	Installation                teardownInstallationPins
	Key, Nonce                  [32]byte
}

type reopenFrame struct {
	Kind  string
	Proof pairedCustodyProof
	Data  []byte
}

func TestQualifiedCustodyProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if os.Getenv("SHAPEBOX_TEST_CUSTODY_REOPEN_CHILD") == "1" {
		input := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10))
		output := json.NewEncoder(os.Stdout)
		var request reopenRequest
		if input.Decode(&request) != nil {
			t.Fatal("missing custody request")
		}
		ask := func(kind string, data []byte, reply any) error {
			if output.Encode(reopenFrame{Kind: kind, Data: data}) != nil {
				return ErrConflict
			}
			return input.Decode(reply)
		}
		r := qualifiedCustodyRestart{SelectorPath: request.Selector, AnchorPath: request.Anchor, Installation: request.Installation, Challenge: request.Challenge, Key: request.Key,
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
		p, sig, err := r.reply(ctx, request.Nonce)
		kind := "reply"
		if err != nil {
			kind = "refused"
		}
		if output.Encode(reopenFrame{kind, p, sig}) != nil {
			t.Fatal("writing custody response")
		}
		return
	}
	r, anchor := restartCustodyFixture(t)
	expected, err := anchor.custodyProof(r.Key)
	if err != nil {
		t.Fatal(err)
	}
	stale := false
	fetch := func(ctx context.Context, nonce [32]byte) (pairedCustodyProof, []byte, error) {
		return runReopenedCustody(t, ctx, r, expected, nonce, stale)
	}
	authority := pairedCustodyAuthority{Key: r.Key, Installation: r.Installation, Challenge: r.Challenge, Fetch: fetch}
	for _, stale = range []bool{false, true, false} {
		proof, err := authority.refresh(ctx)
		if stale {
			if err != ErrConflict || proof != (pairedCustodyProof{}) {
				t.Fatal("obsolete pin accepted")
			}
		} else if err != nil || proof != expected {
			t.Fatal("fresh custody failed", err)
		}
	}
}

func runReopenedCustody(t *testing.T, ctx context.Context, r qualifiedCustodyRestart, expected pairedCustodyProof, nonce [32]byte, stale bool) (pairedCustodyProof, []byte, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestQualifiedCustodyProcess$")
	cmd.Env = []string{"SHAPEBOX_TEST_CUSTODY_REOPEN_CHILD=1", "GORACE=atexit_sleep_ms=0"}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatal("custodian exit", err)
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
	write(reopenRequest{r.SelectorPath, r.AnchorPath, r.Challenge, r.Installation, r.Key, nonce})
	scopes, signs, pins := 0, 0, 0
	scopeFailed := false
	for i := 0; i < 16; i++ {
		var f reopenFrame
		if err := read.Decode(&f); err != nil {
			t.Fatal("read custodian", err)
		}
		switch f.Kind {
		case "current":
			pins++
			pin, err := r.Current(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if stale {
				pin[0] ^= 1
			}
			write(pin)
		case "scope":
			if stale || scopeFailed || pins != 2*(scopes+1) || scopes != signs || scopes >= 2 {
				t.Fatal("unexpected scope request")
			}
			scopes++
			scope, err := r.Scope(ctx)
			if err != nil {
				scopeFailed = true
				scope = teardownReviewScope{}
			} else {
				raw, err := json.Marshal(scope)
				if err != nil {
					t.Fatal(err)
				}
				scopeFailed = sha256.Sum256(raw) != expected.Scope
			}
			write(scope)
		case "sign":
			msg, err := expected.message(nonce, r.Key)
			if stale || scopeFailed || err != nil || pins != 3 || scopes != 1 || signs != 0 || !bytes.Equal(f.Data, msg) {
				t.Fatal("unexpected signing request")
			}
			signs++
			signature, err := r.Sign(ctx, msg)
			if err != nil {
				t.Fatal(err)
			}
			write(signature)
		case "reply":
			if stale || scopeFailed || pins != 5 || signs != 1 || scopes != 2 || f.Proof != expected {
				t.Fatal("incomplete observations")
			}
			return f.Proof, f.Data, nil
		case "refused":
			if !stale && !scopeFailed || f.Proof != (pairedCustodyProof{}) || f.Data != nil {
				t.Fatal("unexpected refusal")
			}
			return pairedCustodyProof{}, nil, ErrConflict
		default:
			t.Fatal("unexpected custodian frame")
		}
	}
	t.Fatal("custodian did not finish")
	return pairedCustodyProof{}, nil, ErrConflict
}
