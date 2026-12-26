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

type custodianBootstrap struct {
	Anchor     pairedIssuerAnchor
	Enrollment *teardownEnrollmentPin
}

type custodianPublication struct {
	Trust    restartTrust
	Selector []byte
}

// After bootstrap the supervisor can request the retained digest or a
// challenge response. Neither command can supply a replacement selector.
type custodianCommand struct {
	Kind  string
	Nonce [32]byte
}

type restartCustodian struct {
	reopened    *jointReopenedCustody
	publication []byte
	pins        *os.File
	qualified   bool
	cancel      context.CancelFunc
	trust       restartTrust
	send        *json.Encoder
	receive     *json.Decoder
}

// Each serial responder inherits the read end of the same pipe. The
// acknowledgement carries no digest and follows a single complete write.
func (c *restartCustodian) requestPin(t *testing.T) {
	t.Helper()
	if !c.qualified || c.pins == nil {
		t.Fatal("no qualified custodian")
	}
	if c.reopened != nil {
		if n, err := c.reopened.writer.Write(c.reopened.digest[:]); err != nil || n != 32 {
			t.Fatal("operator digest pipe", err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, c.cancel)
	defer stop()
	var ack string
	if c.send.Encode(custodianCommand{Kind: "pin"}) != nil || c.receive.Decode(&ack) != nil || ack != "published" || ctx.Err() != nil {
		t.Fatal("missing custodian pin acknowledgement")
	}
}

// The responder can request a challenge only. The supervisor answers
// the custodian's two independent scope reads over this separate pipe.
func (c *restartCustodian) challenge(t *testing.T, ctx context.Context, nonce [32]byte, scope teardownReviewScope, sources [2]teardownReviewSource, late bool) restartFrame {
	t.Helper()
	if c.reopened != nil {
		if late || sources[0] == nil || scope.Installation != c.reopened.restart.Installation {
			t.Fatal("unexpected service custody input")
		}
		return c.reopened.challenge(t, ctx, nonce)
	}
	stop := context.AfterFunc(ctx, c.cancel)
	defer stop()
	if c.send.Encode(custodianCommand{Kind: "challenge", Nonce: nonce}) != nil {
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
		source := sources[reads]
		if source == nil && sources[1-reads] != nil {
			t.Fatal("missing paired enrollment observer")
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

func startRestartCustodian(t *testing.T, anchor pairedIssuerAnchor, enrollment *teardownEnrollmentPin) *restartCustodian {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestTeardownPairedIssuerRestart$")
	cmd.Env = []string{"SHAPEBOX_TEST_CUSTODIAN=1", "GORACE=atexit_sleep_ms=0"}
	c := &restartCustodian{cancel: cancel, qualified: enrollment != nil}
	if c.qualified {
		pins, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		c.pins = pins
		t.Cleanup(func() { pins.Close() })
		defer writer.Close()
		cmd.ExtraFiles = []*os.File{writer}
	}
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
	c.send, c.receive = json.NewEncoder(in), json.NewDecoder(io.LimitReader(out, 2<<20))
	var publication custodianPublication
	if c.send.Encode(custodianBootstrap{anchor, enrollment}) != nil || c.receive.Decode(&publication) != nil ||
		publication.Trust.Key == [32]byte{} || publication.Trust.Installation != anchor.Pins.Scope.Installation ||
		publication.Trust.Challenge != anchor.Pins.Scope.Challenge || len(publication.Selector) > maxQualifiedSelectorSize ||
		c.qualified != (len(publication.Selector) != 0) {
		t.Fatal("custodian bootstrap")
	}
	c.trust, c.publication = publication.Trust, publication.Selector
	return c
}

func runPairedCustodian(t *testing.T) {
	read := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	write := json.NewEncoder(os.Stdout)
	read.DisallowUnknownFields()
	var bootstrap custodianBootstrap
	if read.Decode(&bootstrap) != nil {
		t.Fatal("retained anchor")
	}
	a := bootstrap.Anchor
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	trust := restartTrust{[32]byte(pub), a.Pins.Scope.Installation, a.Pins.Scope.Challenge}
	proof, err := a.custodyProof(trust.Key)
	if err != nil {
		t.Fatal("invalid custody")
	}
	var pins *os.File
	var pin [32]byte
	publication := custodianPublication{Trust: trust}
	if bootstrap.Enrollment != nil {
		pins = os.NewFile(3, "qualified-selector-pins")
		if pins == nil {
			t.Fatal("missing pin pipe")
		}
		defer pins.Close()
		if info, err := pins.Stat(); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
			t.Fatal("expected a pin pipe")
		}
		selector := qualifiedIssuerSelector{Key: trust.Key, Installation: trust.Installation,
			Challenge: trust.Challenge, Enrollment: *bootstrap.Enrollment, Anchor: proof.Anchor}
		publication.Selector, pin, err = selector.encode()
		if err != nil || !selector.matches(a) || pin == [32]byte{} {
			t.Fatal("invalid qualified selector")
		}
	}
	if write.Encode(publication) != nil {
		t.Fatal("publishing custody")
	}
	clear(publication.Selector)
	seen := map[[32]byte]bool{}
	for {
		var command custodianCommand
		err := read.Decode(&command)
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatal("invalid custody command")
		}
		nonce := command.Nonce
		if command.Kind == "pin" {
			if pins == nil || nonce != [32]byte{} {
				t.Fatal("invalid selector request")
			}
			if n, err := pins.Write(pin[:]); err != nil || n != len(pin) || write.Encode("published") != nil {
				t.Fatal("publishing selector pin")
			}
			continue
		}
		if command.Kind != "challenge" || nonce == [32]byte{} || seen[nonce] || len(seen) >= 512 {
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
