//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// A fixture instance holds a single immutable installation across multiple
// responder processes. Its private key never leaves the custodian. Bootstrap
// and scope changes are simulated by the fixture supervisor.
type restartTrust struct {
	Key          [32]byte
	Installation teardownInstallationPins
	Challenge    string
}

type restartCustodian struct {
	qualified bool
	cancel    context.CancelFunc
	trust     restartTrust
	send      *json.Encoder
	receive   *json.Decoder
}

// The responder can request a challenge only. The supervisor answers
// the custodian's two independent scope reads over this separate pipe.
func (c *restartCustodian) challenge(t *testing.T, ctx context.Context, nonce [32]byte, scope teardownReviewScope, source teardownReviewSource, late bool) restartFrame {
	t.Helper()
	stop := context.AfterFunc(ctx, c.cancel)
	defer stop()
	if c.send.Encode(nonce) != nil {
		t.Fatal("custody challenge")
	}
	reads := 0
	for {
		var reply restartFrame
		if c.receive.Decode(&reply) != nil {
			t.Fatal("custody reply")
		}
		if reply.Kind == "scope" {
			if reads == 0 || len(reply.Data) > 0 && reads != 2 {
				t.Fatal("missing custody observations")
			}
			return reply
		}
		if reply.Kind != "observe" || reads >= 2 {
			t.Fatal("unexpected custody stage")
		}
		reads++
		current := scope
		if source != nil {
			if observed, err := source(ctx); err != nil || observed != scope || ctx.Err() != nil {
				current = teardownReviewScope{}
			}
		}
		if late && reads == 2 {
			current.Installation.DataIdentity[0] ^= 1
		}
		if c.send.Encode(current) != nil {
			t.Fatal("current installation observation")
		}
	}
}

func startRestartCustodian(t *testing.T, anchor pairedIssuerAnchor) *restartCustodian {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestTeardownPairedIssuerRestart$")
	cmd.Env = []string{"SHAPEBOX_TEST_CUSTODIAN=1", "GORACE=atexit_sleep_ms=0"}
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
	t.Cleanup(func() {
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Error("custodian exit", err)
		}
	})
	c := &restartCustodian{cancel: cancel, send: json.NewEncoder(in), receive: json.NewDecoder(io.LimitReader(out, 2<<20))}
	if c.send.Encode(anchor) != nil || c.receive.Decode(&c.trust) != nil || c.trust.Key == [32]byte{} ||
		c.trust.Installation != anchor.Pins.Scope.Installation || c.trust.Challenge != anchor.Pins.Scope.Challenge {
		t.Fatal("custodian bootstrap")
	}
	return c
}

func runPairedCustodian(t *testing.T) {
	read := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	write := json.NewEncoder(os.Stdout)
	var a pairedIssuerAnchor
	if read.Decode(&a) != nil {
		t.Fatal("retained anchor")
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	trust := restartTrust{[32]byte(pub), a.Pins.Scope.Installation, a.Pins.Scope.Challenge}
	if _, err = a.custodyProof(trust.Key); err != nil || write.Encode(trust) != nil {
		t.Fatal("invalid custody")
	}
	seen := map[[32]byte]bool{}
	for {
		var nonce [32]byte
		err := read.Decode(&nonce)
		if err == io.EOF {
			return
		}
		if err != nil || seen[nonce] || len(seen) >= 512 {
			t.Fatal("invalid or repeated challenge")
		}
		seen[nonce] = true
		changed := false
		c := pairedCustodian{Key: trust.Key, Observe: func(context.Context) (pairedIssuerAnchor, teardownReviewScope, error) {
			var current teardownReviewScope
			if write.Encode(restartFrame{Kind: "observe"}) != nil || read.Decode(&current) != nil {
				t.Fatal("scope read")
			}
			changed = current != a.Pins.Scope
			return a, current, nil
		}, Sign: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil }}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		proof, sig, err := c.reply(ctx, nonce)
		cancel()
		if (err != nil) != changed || write.Encode(restartFrame{Kind: "scope", Proof: proof, Data: sig}) != nil {
			t.Fatal("custody response")
		}
	}
}
